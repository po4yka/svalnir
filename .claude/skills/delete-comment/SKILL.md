---
name: delete-comment
description: "Remove code comments from a set of Rust or shell files: classify each comment, move decision records to docs/adr/, file excuses in docs/BACKLOG.md, strip the comments, and lower the comment-lint baseline. Use for /delete-comment, or when the comments step of scripts/check.sh fails."
argument-hint: "[FILE|DIR ...]  (default: the 10 files with the most comment lines in scripts/comment-baseline.txt)"
---

# Delete comments

The repository bans code comments. `scripts/comment-lint.sh` is a ratchet: each file in `scripts/comment-baseline.txt` can keep at most its listed number of comment lines, and a new file has none. This skill lowers those numbers. The reason a comment existed must survive in a better home, or be judged worthless.

The lint counts `//`, `///`, `//!`, and `/* */` in Rust and `#` in shell. It does not count `// SAFETY: ` (Clippy `undocumented_unsafe_blocks` requires it), `// design-lint: allow(` (a marker of `scripts/design-lint.sh`), shebangs, and `# shellcheck ` directives. Do not add new comments of these kinds to replace the ones you delete.

## Done when

- Each comment of the selected files has a category, and the action of its category is done.
- `scripts/comment-lint.sh list FILE...` prints nothing for the selected files.
- `scripts/comment-lint.sh update`, then `scripts/comment-lint.sh check` passes.
- The checks of each affected package pass (see "Check").
- The report gives the counts per category, the ADRs, the backlog tasks, and the lines shed.

## Steps

1. Select the files: the arguments, or the 10 files with the most comment lines: `sort -rn scripts/comment-baseline.txt | head -10`. Keep one crate or one directory per run, so that the check stays small.
2. Print the comment lines of each file with `scripts/comment-lint.sh list FILE...` and read each comment with its code. Treat a run of adjacent comment lines as one comment.
3. Give each comment one category (see "Categories"). When two apply, use the first that matches in this order: Excuse, Decision Record, Stale, Tautology.
4. Do the action of the category (see "Actions"). Do not change behavior.
5. Handle the comments that are behavior, not commentary (see "Comments that are behavior") before you strip.
6. Run `scripts/comment-lint.sh strip FILE...`. It deletes each counted comment by its syntax tree, so it does not touch `//` in a string.
7. Run `cargo fmt --all`, which removes the blank lines that the strip leaves.
8. Run the checks, then `scripts/comment-lint.sh update` and `scripts/comment-lint.sh check`.

## Categories

- **Tautology**: the comment says what the code, the name, or the type already says. Examples: `/// The text is empty.` on `Empty`, `// Parse the header` above `parse_header()`, a doc comment that repeats the signature.
- **Excuse**: the comment admits that the code is weaker than it must be, or explains away a defect. Examples: a workaround, a known race, "for now", "until", "best effort", "this is not correct when", a magic number with "good enough", a skipped check, a `TODO`, `FIXME`, `HACK`, or `shortcut:`.
- **Stale**: the comment refers to code, a name, a file, a behavior, a version, or a plan that is no longer true. Confirm it with a search before you choose this category.
- **Decision Record**: the comment records an important decision that the code cannot show: why this design and not the obvious other one, an invariant that a caller must keep, a platform behavior that forced the code, a security or data-loss reason. A comment that only explains how the code works is not a decision record.

## Actions

| Category | Action |
| --- | --- |
| Tautology | Delete. |
| Stale | Delete. |
| Excuse | Delete, and add one task to the `CMT` area of `docs/BACKLOG.md` for each defect. Several comments about one defect give one task. |
| Decision Record | Delete, and record the decision in `docs/adr/`. If an owning specification in `docs/` already states the decision, the specification is its home: add nothing, and give the section in the report. |

### ADR

Use the next free number in `docs/adr/` and the format of `docs/adr/README.md`. Group the decisions of one subject in one ADR; do not write one ADR per comment. Add the ADR to the index in `docs/adr/README.md`. Write it as planned or present behavior with the code path, in the style of the other documents (ASD-STE100, one line per paragraph).

### Backlog task

Add the task under `## CMT: Comment debt` in `docs/BACKLOG.md` with the next free `CMT-NN` number, and update the task count of the `CMT` row in the "Areas" table and the total below it. Use the fields of "How to read a task": a title, the line `P3 · S · Later · merges 0` (raise the priority for a safety defect), **Behavior** (the fixed behavior), **Changes** (the crate and file), and **Accept** (the test that shows the fix). Quote the deleted comment in the **Behavior** line.

## Comments that are behavior

- **clap derive** (`crates/svalnir-cli/src/cli.rs`): a doc comment on a `Parser`, `Args`, `Subcommand`, or `ValueEnum` item is its `--help` text. Move the text to `#[command(about = "...", long_about = "...")]`, `#[arg(help = "...", long_help = "...")]`, or `#[value(help = "...")]` before you strip. Compare `svalnir --help` and the help of each changed subcommand before and after: the text must not change.
- **Doc-tests**: a fenced block in a doc comment with no language or with `rust` is a test. Move it to a unit test before you strip. A `text` block is not a test.
- **Doc attributes in macros**: a doc comment in a `macro_rules!` call can feed a generated item. Strip it, then build.

## Check

For each affected package, from `cargo metadata --no-deps --format-version 1`:

```sh
cargo fmt --all --check
cargo clippy -p PACKAGE --all-targets --locked -- -D warnings
cargo test -p PACKAGE --locked
RUSTDOCFLAGS="-D warnings" cargo doc -p PACKAGE --no-deps --locked
scripts/check.sh comments links typos
```

`cargo doc` catches an intra-doc link to a deleted item. For a shell script, run `shellcheck` and its `--self-test` if it has one.

## Report

Give the counts per category, the lines shed (`git diff --numstat` deletions minus additions in the stripped files), each new ADR and backlog task by its identifier, and the specification sections that already held a decision. Before the first strip of a run, `scripts/comment-lint.sh count` gives the total that is left.
