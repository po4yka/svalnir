# Fuzz harnesses

This directory has the fuzz harnesses of the validation family VAL-14 in [docs/VALIDATION.md](../docs/VALIDATION.md#val-14--parsing-concurrency-and-native-boundaries). It is a `cargo-fuzz` crate with its own workspace and its own `Cargo.lock`. It is not a member of the root workspace, so `scripts/check.sh` does not build it, and it is not part of a release artifact.

## Targets

| Target | Decoder | Properties |
| --- | --- | --- |
| `config_parse` | `svalnir_core::config::parse_and_validate` | No panic. Two calls on the same text give the same result. A validated configuration has no findings. |
| `plan_document` | `Plan` and `PlanOutcome` of `svalnir-core`, decoded with `serde_json` | No panic. A decoded value encodes and decodes to the same value. |
| `journal_records` | The record types that the journal of `svalnir-agent` decodes: `Operation`, `Step`, `RequestEnvelope`, `Principal`, `ActionError`, `QueuedRequest`, `RequestCompletion` | No panic. A decoded value encodes and decodes to the same value. |
| `helper_request` | `svalnir_privileged::request::decode_request` | No panic. The encoding of an accepted request is accepted and gives the same request. |
| `helper_response` | `svalnir_privileged::response::decode_response` | No panic. An encoded response decodes to the same response. |
| `grammars` | `parse_duration` and `parse_byte_size` of `svalnir-core` | No panic. An accepted value has the same value in `ms` or in `B`. |
| `process_arguments` | The `KERN_PROCARGS2` parsers of the process collector of `svalnir-agent` | No panic. An argument has no NUL. The environment parser gives only the names that the caller asks for, each one time at most, and refuses a buffer that is not complete. |
| `git_index` | The Git index parser of `git.linked-worktree` | No panic. A path has no NUL. The number of entries is in the bound of the file size. |
| `property_lists` | The XML property list parsers of the Xcode rules and the binary property list parser of `simulator.devices` | No panic. An accepted dictionary has no key two times. An accepted XML dictionary has 64 keys at most. |
| `tool_outputs` | The parser of the output of `paseo ls --json` and the parser of `Package.resolved` | No panic. A busy directory of a Paseo listing is absolute. Two parses of the same `Package.resolved` give the same pins. |
| `bulk_records` | The `getattrlistbulk(2)` record parser of the scanner of `svalnir-agent`, with the split of a batch into records | No panic. No more entries than the claimed count and than the batch holds. A name ends with its one NUL and has no other NUL. An exact record never names a directory. |

The private decoders of the journal read their text from an SQLite row, so no target calls them directly. The `journal_records` target decodes the same types with the same `serde_json` call.

The targets `process_arguments`, `git_index`, `property_lists`, `tool_outputs`, and `bulk_records` call private parsers of `svalnir-agent` through the module `svalnir_agent::fuzzing`, which only a build with the feature `test-support` has. The fuzz crate enables that feature. The Paseo parser resolves a listed path on the host with a read-only call, so the target gives a home directory that does not exist. The kernel packs the records of `getattrlistbulk`, but a file name in a record is chosen by whoever named the file, for example in a downloaded archive or a shared folder.

### Decoders with no target

The review of the decoders of untrusted input (REL-11, 2026-12-02) found these decoders with no target, and the reason:

| Decoder | Reason |
| --- | --- |
| The MCP message handler of `svalnir mcp` (`svalnir-cli`) | It decodes a message with `serde_json` into a `Value` and then runs the tool that the message names, with effects on the host. The `serde_json` decoder has its own fuzzing. A target needs a handler with no effect first. |
| The listening socket parser of the process collector | Its input is a fixed-size `proc_pidinfo` record that the kernel writes, not text of a different program. |
| The configuration file readers of the cache and clear rules | They read a file and then decode a small `key = value` or JSON text. The decode step is not a separate function. |
| The stored records of the agent (status, controller, lifecycle, start failure, authority, saved scan) | `serde_json` decodes of records that only Svalnir writes in the private state directory. The `journal_records` and `plan_document` targets cover the same decoder on the shared types. |
| The `csrutil` output parser and the CLI argument parsers | The input is the output of a system tool or an argument of the user. |

## Seed corpora

`seeds/TARGET/` has the seed inputs of each target. The JSON seeds are the `serde_json` encodings of the sample values of the unit tests of `svalnir-core` and `svalnir-privileged`. The configuration seeds are copies of `crates/svalnir-cli/fixtures/`. The seeds of `bulk_records` are batches in the little-endian layout of the record helper of the unit tests of the scanner, with a first byte that gives the claimed count.

## Run a target

The commands need `cargo-fuzz` 0.13 and a nightly toolchain. Give the target triple: without it, a `cargo-fuzz` binary for `x86_64` builds for `x86_64-apple-darwin`. Put the working corpus and the artifacts outside the seed directory, so a run does not change `seeds/`:

```sh
cd fuzz
cargo +nightly fuzz build --target aarch64-apple-darwin
mkdir -p corpus/config_parse artifacts/config_parse
cargo +nightly fuzz run --target aarch64-apple-darwin config_parse \
    corpus/config_parse seeds/config_parse -- \
    -max_total_time=60 -rss_limit_mb=2048 -timeout=10 -max_len=65536 \
    -artifact_prefix=artifacts/config_parse/
```

The limits are the input, time, and memory limits that VAL-14 requires. `corpus/` and `artifacts/` are ignored by Git. To reproduce a failure, give the artifact file in the place of the corpus directories.

A fuzz run is not recorded evidence for VAL-14 until `docs/VALIDATION.md` records it.
