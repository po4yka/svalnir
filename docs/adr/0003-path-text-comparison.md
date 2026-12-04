# 0003. Path text comparison in protections and plans

Status: Accepted (2026-12-04)

Code: `crates/svalnir-core/src/policy/protection.rs`, `policy/control.rs` (`PathSet`, `is_canonical`), `policy/file_protection.rs`, `plan/paths.rs`, `plan/cleanup.rs`, `rule.rs`, `config/layout.rs`, `config/schema.rs`, `storage/rules.rs`

## Context

The core reads no filesystem. It compares path texts, and the default macOS volume ignores case and Unicode normalization. `docs/CLEANUP_RULES.md` section 5 states that the comparison fails closed. These are the decisions of the code that the specifications do not state.

## Decision

- A comparison that can only add a protection ignores ASCII case, because a false match on a case-sensitive volume is the safe direction. The executable-path match of a process protection, the names of `config/layout.rs`, and the `.lock` suffix of a branch name fold case.
- A comparison that removes a protection is exact: the `/usr/local` exception of the file catalog, and `joins_to` of `plan/paths.rs`. A parent of a protected directory stays protected also when the comparison puts it below the local directory.
- A path with an empty, `.`, or `..` component is not classified and not matched, because it can name a place outside its text prefix. A path list is applied only to a canonical path, because a component-wise comparison can miss a protection on another spelling. A protected descendant with `.` or `..` is refused, because it would protect nothing.
- The association of a process is read without the membership check for a protection, so a claim with no verified method still protects.
- `plan/paths.rs` and `policy/control.rs` each have a `PathSet`; a test compares the two.
- In a cleanup plan, `path` equals the root path joined with the relative entry, and one root identity has one path and one object, so the protection checks apply to the object that the plan binds.
- A selection preset only filters: it cannot add an entry, enable a rule, remove a protection, or grant authority, and it is not part of the plan.
- Two layout patterns are treated as overlapping, because two patterns can match one name although neither matches the other as text (`gen-*`, `*-out`).
- A symbolic link is never a storage-category marker, and a marker probe opens no file and follows no link.

## Consequences

A new comparison states which direction it moves a protection and uses the matching form. A normalization table, if one is added, goes into both `PathSet` types together.
