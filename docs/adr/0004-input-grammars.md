# 0004. Input grammars and user-visible text

Status: Accepted (2026-12-04)

Code: `crates/svalnir-core/src/config/schema.rs` (`is_branch_name`), `config/finding.rs`, `config/validate.rs`, `config/template.rs` (`TEMPLATE_REVISION`), `action/client_name.rs`, `rule/version.rs`, `process.rs` (`Pid::new`)

## Context

Configuration values, client names, and identifiers reach Git arguments, signals, and output. These are the decisions of the grammars that the specifications do not state.

## Decision

- A branch name that passes `is_branch_name` is safe as the last part of `refs/heads/NAME` in a Git query argument: it cannot be an option or a revision expression.
- A client name refuses zero-width, bidirectional-control, and filler characters, because they can make a name look blank or like another name.
- The code of a configuration finding is the wire contract and does not change between releases; a client selects on the code. A finding message names keys and permitted values and never repeats a value of the document. A syntax finding has a fixed message and a position, because a parser message can repeat text of the document.
- `TEMPLATE_REVISION` changes with each change of a template value.
- A `ProductThenVersion` version refuses `-` and `+`, because the versions of this form are releases and a suffix such as `-backup` is not a pre-release.
- `Pid::new` refuses zero and negative values, because they address the kernel or a process group, before any signal.

## Consequences

A new grammar that reaches a command argument, a signal, or output states which values it refuses and why.
