# Architecture decision records

An ADR records one decision about the code that the code cannot show: why this design and not the obvious other one, an invariant that a caller must keep, or a platform behavior that forced the code. The code bans comments (step `comments` of [CONTRIBUTING.md](../../CONTRIBUTING.md#static-checks)), so this directory is the home of such a decision when no specification in `docs/` already owns it. Where an ADR and an owning specification disagree, the specification applies; correct the ADR in the same change.

## Format

Name the file `NNNN-short-title.md`, with the next free number. Never reuse a number; to retire an ADR, set its status to `Superseded by NNNN` or `Withdrawn`.

```markdown
# NNNN. Title

Status: Accepted (YYYY-MM-DD)

Code: `path/to/file.rs` (`item`), ...

## Context

The forces and the facts that made a decision necessary.

## Decision

What the code does, as present behavior.

## Consequences

What a change to the code must keep, and what the decision costs.
```

## Index

| ADR | Title | Status |
| --- | --- | --- |
| [0001](0001-fail-closed-plans-and-records.md) | Fail-closed reading of plans, records, and outcomes | Accepted |
| [0002](0002-grant-and-incident-durability.md) | Grants, activation, pause, and rearm across failed writes | Accepted |
| [0003](0003-path-text-comparison.md) | Path text comparison in protections and plans | Accepted |
| [0004](0004-input-grammars.md) | Input grammars and user-visible text | Accepted |
| [0005](0005-process-evidence.md) | Process evidence across boots and races | Accepted |
| [0006](0006-quick-look-panel.md) | Quick Look panel with no responder-chain controller | Accepted |
