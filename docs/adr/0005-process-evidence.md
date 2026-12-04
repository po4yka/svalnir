# 0005. Process evidence across boots and races

Status: Accepted (2026-12-04)

Code: `crates/svalnir-core/src/process.rs`, `plan/stop.rs`, `id.rs` (`ApplicationInstanceId`)

## Context

`docs/RESOURCE_MODEL.md` sections 2 and 11 define a process generation and membership evidence. These are the decisions that the specifications do not state.

## Decision

- The PID and start time of another boot are no evidence: they can name another process. Such a process, or a process with an application association, is a stop target only through its instance.
- `code_signature: None` means that no evidence was recorded, not that the process is unsigned.
- An unrecognized association kind is not `Unattributed`.
- `has_same_evidence` returning `true` is not atomic with a later signal; `false` forbids the signal.
- An `ApplicationInstanceId` does not convert to an `IdentityId`, because an application scope refers to a membership snapshot and the members of an instance can change.

## Consequences

An executor checks the evidence again immediately before each signal and treats a mismatch as a refusal.
