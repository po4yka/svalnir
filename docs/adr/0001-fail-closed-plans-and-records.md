# 0001. Fail-closed reading of plans, records, and outcomes

Status: Accepted (2026-12-04)

Code: `crates/svalnir-core/src/action/plan.rs` (`Validity::is_expired`, `FileBinding`, `is_absolute_root`, `PlanApproval`, the target-kind decoding, the charge and target checks of `Plan::seal`), `action/outcome.rs`, `action/error.rs`, `action/checked.rs`, `authority.rs` (`required_option`), `digest.rs`, `plan/apply.rs` (`check_approval`), `grant/authorize.rs`, `policy/memory.rs`, `policy/evidence.rs`, `rule.rs` (`resolve`, `into_inner`)

## Context

A plan, an authority record, and an outcome cross process boundaries and builds. A value that a reader cannot interpret, a missing value, or a value that a caller states again must never give more authority or a retry of an irreversible step. The specifications state the general rule (`docs/ACTION_CONTRACTS.md` sections 3, 4, 9, and 10); these are the decisions of the code that the specifications do not state one by one.

## Decision

- A plan is expired when its clock domain or boot differs from the present one, or when the clock reads earlier than the build time: a plan that cannot be shown to be current is not current. A wait for a graceful exit does not extend the expiry.
- The sealed binding of a rule target holds its layout, and authorization reads the layout from the binding, not from its caller, so a caller cannot name a validated layout for a proposed target.
- The plan builder and the filesystem executor use one function, `is_absolute_root`, so a sealed plan never has a root path that the executor refuses.
- A plan with a target kind that this build cannot bind is refused; it is never read as an application target.
- A charge of zero items is refused, because it would fit in an exhausted allowance.
- Two targets never bind the same object, because they would give two steps and two charges for one irreversible action.
- `PlanApproval` names only the plan and the reviewed digest. The executor reads the plan content from its own state, so a client cannot change what runs. `check_approval` also compares the mode on its own, so a client that reviewed the digest cannot ask for another mode.
- The effect of an owner operation is at most `Possible`, because the producer command selects its own data.
- The next step after an error comes from the dispatch state: a `not_submitted` error in a record whose call was, or possibly was, submitted gives `Reconcile`, never a retry.
- The error record has a stable code and no message and no foreign payload; a client builds its text from the code.
- `Checked<T>` gives read access only. A change needs a new record and a new check, and decoding runs the check again; `rule::Checked::into_inner` exists for that reason, and `resolve` checks the exact revision of a rule again, so a registry never substitutes another revision.
- `required_option` makes an absent key a decode error. The derived decoding would give `None`, which for an expiry, a pause, or a bound grant is the least restrictive value.
- A digest binds content. It is not a secret and not an authorization, and its JSON encoding is part of the schema version of the record.
- Second checks behind `Plan::seal` stay in `authorize` (a force step with no strategy) and in the memory guard (a blocker reason when evaluation and snapshot disagree), as defense in depth.
- A duration that overflows saturates to the maximum, so a wait gets longer and never shorter.

## Consequences

A change to these types keeps each refusal. A new target kind, mode, or dispatch state needs its own decision before a reader accepts it. A schema change of a plan or a record gives a new schema version, with no migration.
