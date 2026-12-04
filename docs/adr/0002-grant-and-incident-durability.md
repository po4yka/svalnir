# 0002. Grants, activation, pause, and rearm across failed writes

Status: Accepted (2026-12-04)

Code: `crates/svalnir-core/src/grant/guard.rs`, `grant/state.rs`, `grant/activation.rs`, `grant/pause.rs`, `grant/rearm.rs`, `grant/scope.rs` (`PolicyScope`, `fixed_settings`)

## Context

`docs/ARCHITECTURE.md` section 11 and `docs/POLICY_SPEC.md` sections 5, 8, and 14 state that a change that adds authority applies only after it is durable and a change that removes authority applies at once. The grant module also has these decisions, which the specifications do not state.

## Decision

- A grant covers a policy revision only when the scope of the revision is not wider than the accepted scope. The check does not depend on the revision identity, so a reused identity gives no authority.
- An enable request must name the reviewed revision; a request with none is refused, so a grant never binds a revision that nobody saw.
- A new grant identity must not be in use, so a plan that names an earlier generation does not match.
- An enable replaces the `Disable` and `Revoke` inhibitions, because it is the latest request of the user, but not an activation `Restriction` that is not yet durable.
- When the generation of a grant cannot grow, the revocation flag is the only change left, because a revoked grant covers nothing.
- A record with duplicate guard entries gives no authority.
- The activation digest is computed from the bytes that the caller validated, not from a later read. `content_is_active` lets a client that lost the reply of an apply see that its configuration is in effect.
- The resume floor function is public so that the controller and authorization share one rule.
- `PolicyScope` records the settings that have one value in schema version 1, so a later schema with another value is a difference, and a difference fails closed to widening.
- A redelivered rearm request is recognized only by its exact identifier, the same user, and a matching earlier generation. After a restart it gets the result of its first delivery, before any check that depends on time. A record with an incomplete generation history is refused, because it hides earlier usage and makes the generation limit meaningless.

## Consequences

A new grant operation states whether it adds or removes authority and follows the matching write rule. A change to the scope comparison keeps "unknown is widening".
