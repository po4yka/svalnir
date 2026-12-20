# Svalnir Resource Model

**Status:** Design specification. The Milestone 1 collectors of `svalnir-agent` implement a part of this model for macOS. No collector, native backend, or supported macOS matrix is claimed as verified.  
**Last reviewed:** 2026-11-17

This document defines what Svalnir measures, how observations retain their meaning, and which conclusions consumers may draw. [ARCHITECTURE.md](ARCHITECTURE.md) assigns component responsibilities. [POLICY_SPEC.md](POLICY_SPEC.md) defines intervention thresholds and evidence windows; [ACTION_CONTRACTS.md](ACTION_CONTRACTS.md) defines execution outcomes. [CLEANUP_RULES.md](CLEANUP_RULES.md), [INTERFACES.md](INTERFACES.md), and [VALIDATION.md](VALIDATION.md) specify eligibility, transport, and verification. [THREAT_MODEL.md](THREAT_MODEL.md) covers incorrect or stale measurements as threat T-07.

## 1. Accounting principles

An observation is a measurement about an identified scope, acquired by a particular worker during a bounded interval. Its value is meaningful only with its unit, source, identity, coverage, and time context.

The model must preserve these distinctions:

- Unknown, denied, unsupported, stale, and measured zero are different conditions.
- A display label, path, PID, or application name is not sufficient target identity.
- Logical file length, allocated storage, estimated reclaimability, admission charge, and observed capacity improvement are different quantities.
- RSS, physical footprint, compressed memory, and swap cannot be substituted or freely added.
- A complete measurement of one scope does not establish complete visibility of its surrounding system.
- Observing pressure or a large consumer grants no authority to modify it.
- Accepted dispatch, verified target effect, and resource recovery remain separate facts.

No collector silently changes a metric's definition to preserve a populated dashboard. Unsupported fields remain visible as unavailable; policy evaluates its declared requirements.

## 2. Identities and scopes

Domain types carry opaque IDs plus evidence available to the trusted collector. Public identifiers must not expose raw kernel handles or imply that possession authorizes an operation.

| Identity | Required interpretation |
| --- | --- |
| Host and boot | Distinguish a machine from its current boot; prevent mixing counters and process generations across boots |
| Worker and collector epoch | Identify the actual collecting process and a particular collector lifetime; restart creates a new epoch |
| Volume and mount | Bind filesystem evidence to the mounted volume and mount generation; a mount path can be reused |
| Capacity domain | Identify a verified shared-capacity relationship, such as an APFS container, for coordination and deduplication |
| File object and directory entry | Distinguish the observed object from the particular name through which an action would address it |
| Process generation | Bind PID, start evidence, owner, boot context, and verified executable/job evidence |
| Application instance | Identify a running application or managed-job instance and its documented attribution method |
| Membership snapshot | Identify the exact process-generation set attributed to an application at a particular revision |

Keep native identifiers, filesystem evidence, and confidence in the identity record. A volume UUID, device number, inode, or process start timestamp alone is not a universally durable identity. Missing evidence limits the operations that the record can support.

File identity includes the approved root, relative entry, mount/volume evidence, object type, ownership, and available file identifiers. Aliases can refer to one object; a replacement at the same path is a different target. Process identity similarly distinguishes a restarted application from its predecessor even when its PID or bundle identifier matches. Identity checks do not establish an atomic conditional unlink or signal operation; the execution contracts retain those residual races.

An observation's scope references one identity record. An application scope references a membership snapshot, so a sum cannot silently acquire new members. Shared services may have their own scope and remain unattributed. System metrics do not authorize cross-user process or file disclosure.

Paths and names are presentation data. Preserve filesystem names losslessly in the internal model and use the interface's escaped or encoded representation when they are not valid display text. Do not replace an unrepresentable name with a different actionable path.

## 3. Units and numerical representation

Use distinct internal types for bytes, page counts, entry counts, durations, counter values, and identities. All conversions use checked arithmetic and validated native lengths and signedness.

| Quantity | Canonical meaning |
| --- | --- |
| Bytes | Integer bytes; decimal `GB` and binary `GiB` are presentation choices |
| Pages | Integer count with the applicable runtime VM page size retained |
| Duration | Integer nanoseconds internally; policy syntax may use explicit larger units |
| Timestamp | Monotonic nanoseconds within a named clock domain; UTC wall time for display |
| Counter | Integer cumulative count with its reset identity and unit |
| Rate | Finite approximation with numerator unit, interval, and input observations |
| Delta | Signed difference between comparable observations; negative values are valid |
| State | Defined enumeration, such as native memory pressure |

At JSON boundaries, exact integer quantities use canonical base-10 strings: bytes, counters, nanoseconds, sequence numbers, and potentially 64-bit revisions. Unsigned values use `"0"` or digits without a leading zero; signed deltas may start with `-`, excluding negative zero. Small structural discriminators such as the outer schema version may be JSON integers as specified in [INTERFACES.md](INTERFACES.md). IDs are opaque strings.

Unsigned byte/count/time fields have the range `0..=18446744073709551615`. Differences use a checked signed representation capable of the full difference between two such values; intermediate multiplication may use a wider type but must fit the declared output. Narrower native counters retain their source width and reset semantics.

Finite approximate rates and ratios may be JSON numbers with a declared definition. JSON must never contain `NaN`, infinity, or an overflowing value coerced to the nearest representable integer. Reject malformed, out-of-range, or unit-incompatible input. Native sentinel values do not become enormous unsigned measurements. An unavailable value is `null` with a reason; zero means a successful measurement of zero.

## 4. Canonical observation envelope

`Observation<T>` has the following logical fields. The serialized example is normative for the envelope shape; registered metric definitions constrain `T`.

| Field | Contract |
| --- | --- |
| `metric_id` | Stable metric name with one documented meaning |
| `scope` | `kind` and `identity_id` identifying the measured subject |
| `value` | Typed scalar, state, or explicitly registered structure; `null` when unavailable |
| `unit` | Registered unit; consumers must understand it before arithmetic |
| `kind` | `gauge`, `counter`, `rate`, `state`, or `estimate` |
| `availability` | `available` or `unavailable` |
| `reason` | `null` when available; stable reason code otherwise |
| `coverage` | `complete`, `partial`, or `unknown`, relative to the declared scope |
| `source` | Adapter/revision, native API and field, and actual worker identity |
| `sample` | Unique acquisition identity, clock/boot/collector context, interval, and wall timestamp |

```json
{
  "metric_id": "disk.available_bytes",
  "scope": {
    "kind": "volume",
    "identity_id": "vol_example"
  },
  "value": "8589934592",
  "unit": "byte",
  "kind": "gauge",
  "availability": "available",
  "reason": null,
  "coverage": "complete",
  "source": {
    "adapter_id": "macos.statfs",
    "adapter_revision": "1",
    "native_api": "statfs",
    "native_field": "f_bavail * f_bsize",
    "worker_id": "worker_example"
  },
  "sample": {
    "sample_id": "sample_example",
    "clock_domain": "clock_example",
    "boot_id": "boot_example",
    "collector_epoch": "collector_example",
    "started_monotonic_ns": "120000000000",
    "finished_monotonic_ns": "120003000000",
    "captured_at": "2026-11-16T12:00:00.003Z"
  }
}
```

The example is illustrative. Replaying or redisplaying an observation retains `sample_id`, acquisition times, and provenance. A new transport message is not a new measurement.

Unavailable reasons include `permission_denied`, `unsupported`, `resource_gone`, `not_initialized`, `transient_failure`, `identity_changed`, `inconsistent_data`, `clock_discontinuity`, `overflow`, and `not_collected`. Keep bounded native error details separately from stable reasons; redact private paths and arguments from ordinary diagnostics.

Coverage is independent of availability. A scan can successfully report a partial sum. Its scan record must identify exclusions, visited entries, skipped/unreadable entries, cancellation, and unresolved regions. `complete` means complete for the recorded scope and collection method, not an atomic view of a changing filesystem.

A failed current query produces an unavailable observation. An older successful observation can remain in history with its original timestamp. Clients may label it “last observed,” but must not substitute it into current admission without satisfying freshness.

The initial registered `unit` spellings are `byte`, `page`, `entry`, `nanosecond`, `percent`, and `state`. The initial scope `kind` spellings are `host`, `volume`, `capacity_domain`, `process`, `application`, and `scan`. A `scan` scope references one scan and its recorded inventory. A decoder keeps an unknown `unit`, `kind`, `coverage`, `reason`, scope `kind`, or state value as an explicit unrecognized value with its received text. An `availability` other than `available` and `unavailable` is also kept as an unrecognized value: the observation has no usable value and no usable reason, and a consumer must not read it as available. A decoder rejects an observation whose `value` and `reason` do not agree with a known `availability`, or whose sample finishes before it starts. An observation value type must not encode to JSON `null`. A decoder rejects an available value whose registered unit is not a unit of its value type, for example a `page` unit on a byte value. Under a unit that the build does not recognize, the observation is kept and gives out no value. An application scope carries the identity of a membership snapshot, not of the application instance.

Unknown units, states, metric definitions, or incompatible revisions cannot be coerced to known meanings. A client that cannot interpret a new pressure state renders it as unsupported or unknown, never normal.

## 5. Time, freshness, and snapshots

The macOS clock adapter must normalize supported native timestamps to a host-wide monotonic nanosecond timeline. Agent and helper can compare times only when their `clock_domain` and `boot_id` match and the shared adapter's conversion is validated. Process-local Rust `Instant` origins are not interchangeable wire timestamps. Another clock domain needs an explicit validated conversion; otherwise cross-domain age and interval calculations are unavailable.

Acquisition start and finish bound when a reading was obtained. A consumer conservatively computes age from acquisition start and checks maximum acquisition duration and inter-metric skew. Long-running scans retain per-region acquisition bounds rather than claiming that their final publication time timestamps every entry.

Freshness is derived for the current request or policy predicate. It depends on maximum age, scope identity, collector continuity, source support, required coverage, and clock validity. Do not store an authoritative `fresh: true` flag. Human history uses RFC 3339 UTC `captured_at`; wall-clock corrections cannot advance sustain periods or cooldowns.

A published snapshot is an immutable collection with a publication revision. Its stream barrier guarantees transport ordering as defined in [INTERFACES.md](INTERFACES.md), not simultaneous kernel observation. Every constituent retains its acquisition window. Consumers reject excessive skew when combining values.

Sleep, wake, boot changes, collector restart, and relevant identity discontinuities invalidate qualification windows. Wake requires new observations even if the selected monotonic clock includes sleep. Downtime cannot establish uninterrupted pressure or recovery. These events do not reset incident budgets or grant a new intervention allowance.

History downsampling retains the method, contributing interval, gaps, and useful extrema. An average or interpolated history point cannot replace a fresh native sample for policy qualification.

## 6. Counter deltas and trends

For comparable cumulative counter readings `C0` and `C1`:

```text
delta = C1 - C0
rate_per_second = delta / (elapsed_monotonic_ns / 1_000_000_000)
```

A valid interval requires matching metric definition, unit, scope generation, reset domain, and clock domain; distinct ordered samples; a positive elapsed duration; and no disallowed gap or sleep boundary. Use checked subtraction before approximate division. Retain both sample IDs and the interval in derived provenance.

The evidence of a sleep boundary is the cumulative sleep time of the host in the current boot, read at each sample. On macOS it is the continuous monotonic clock minus the uptime clock, which stops while the host sleeps. Two samples with different sleep times have a sleep boundary between them, also when the interval is shorter than the permitted gap. A sample with no sleep time gives no evidence, so its interval is unavailable. A value that divides by the elapsed time, such as a counter rate or a CPU use, needs this evidence. The windows of observation of the agent need a different rule, because the read of the sleep time fails now and then on a loaded host: the agent compares each sleep time with the latest one that had a value, so a sample with no sleep time hides no sleep, and the next sample with a value shows it. A sample with no sleep time is not a discontinuity by itself; a read that found a sleep during it is one at once, and so is the third sample in a row with no sleep time.

If the counter decreases, report a reset or discontinuity. Do not emit negative activity, assume wraparound, clamp to zero, or join across restart without a documented counter-specific contract. A changed VM page size or CPU-capacity convention also invalidates the corresponding rate interval.

Gauge differences, including footprint growth, are signed and have different semantics from counter activity. A growing footprint may identify a workload trend; it does not prove a leak. Missing samples create a gap, not evidence of steady growth. Forecasts carry their model and uncertainty and remain advisory under the policy specification.

## 7. Disk capacity

The baseline disk trigger uses user-available capacity for the selected volume. [Apple's `statfs` documentation][statfs] distinguishes its block counts and filesystem block size.

| Metric | Source or definition |
| --- | --- |
| `disk.total_bytes` | Valid `f_blocks * f_bsize` |
| `disk.free_bytes` | Valid `f_bfree * f_bsize` |
| `disk.available_bytes` | Valid `f_bavail * f_bsize`; baseline policy input |
| `disk.important_available_bytes` | Foundation capacity for important usage |
| `disk.opportunistic_available_bytes` | Foundation capacity for opportunistic usage |
| `disk.scan_explained_bytes` | Allocated size below the root of one saved scan of the volume; an entry of the capacity report only |
| `disk.scan_unexplained_bytes` | Checked (`disk.total_bytes` minus `disk.free_bytes`) minus `disk.scan_explained_bytes`, kind `estimate`; an entry of the capacity report only |
| `disk.local_snapshot_count` | Number of local snapshots of the volume, from the fixed system tools ("Local snapshots" below); unavailable when no tool gives a list |
| `disk.important_minus_available_bytes` | Signed `disk.important_available_bytes` minus `disk.available_bytes`, kind `estimate`; an entry of the capacity report only |

`f_bsize` is the filesystem block unit for these calculations. `f_iosize` is not a capacity multiplier. Preserve returned types, validity, and multiplication overflow checks rather than assuming every native field is usable on every filesystem.

Foundation's usage-dependent capacity values are distinct planning inputs. They must not replace `disk.available_bytes` under an unchanged policy or be added to physically available capacity. Preserve unsupported/absent results. Query the intended volume, not whichever volume contains the executable. [Apple's capacity guidance][capacity] describes these usage categories.

APFS volumes can share container space while applying volume reserves or quotas. Retain both selected-volume capacity evidence and a verified capacity-domain relationship. Do not add the available values of sibling volumes to produce a host total. An aggregate view either shows separate scoped measurements or uses a verified domain-level source with its own definition. [Apple's APFS documentation][apfs] describes space sharing and volume limits.

A missing, unmounted, inaccessible, or read-only volume does not have zero available bytes by implication. Read-only state is an independent action constraint. Unknown capacity-domain membership blocks shared-domain automation unless the architecture's explicitly supported deployment restriction resolves coordination.

Capacity snapshots can change immediately after collection. Neither collection nor a Svalnir lease reserves space against other applications.

The build has a read-only capacity report, a capacity history, and an estimate of the time to a threshold for the startup data volume (owner decision of 2026-11-20). `svalnir report` shows them. They are not validated on a host. They change nothing on the host, and they authorize no action.

- **Capacity report.** Four separate, labeled entries: `disk.scan_explained_bytes`, `disk.scan_unexplained_bytes`, `disk.local_snapshot_count`, and `disk.important_minus_available_bytes`, and the capacity groups below. Each entry is an observation of the volume scope with its own source, sample, and unavailable reason. The scan entries use the saved scan that `--scan` names, or else the newest saved scan of the volume. With no such scan, they are unavailable with `not_collected`; with a scan of a different volume or with no volume identity, with `identity_changed`. A partial scan gives partial coverage. When the scan measured more than the used capacity, for example because clones share blocks, the unexplained entry is unavailable with `inconsistent_data`. The unexplained capacity includes the other volumes of the container, local snapshots, and files outside the scan root. It is not reclaimable capacity. Do not add an entry to the available capacity or to a reclaim estimate. The report removes no snapshot.
- **Capacity groups.** Backlog task `STOR-16` (in code in `svalnir_agent::capacity::groups`, not validated on a host). Beside the unexplained entry, the report has labeled group entries that name parts of the used capacity of the container. Each entry has its group, a label, its path or mount point, its source, its sample time, and a value in allocated bytes (with `partial` when the value is a lower bound), or "unavailable" with a stable reason and a detail. The groups are, in this sequence:
  1. `other_volume`: each other mounted volume of the capacity domain (the APFS container) of the volume that is not a system volume, one entry each, with its used bytes from `getattrlist` with `ATTR_VOL_SPACEUSED`. A system volume is a volume mounted at `/` or below `/System/Volumes/`.
  2. `system_data`: one entry, the sum of the used bytes of the system volumes of the container other than the volume itself (for example the sealed system volume, `Preboot`, `VM`, and `Update`), with the mount points in the detail. A volume that is not mounted, for example `Recovery`, is not in the sum, so the value is a lower bound and `partial`.
  3. `installed_applications`: one entry, the sum of the allocated sizes of the bundles of the application inventory (section 8, "Application inventory") on the volume; a bundle on another volume of the container, for example in `/System/Applications` on the sealed system volume, is in `system_data` and not here. A bundle with no measured size makes the value partial.
  4. `media_library`: each media library of the user, as one size each: each `Pictures/*.photoslibrary`, `Music/Music`, and `Movies/TV` in the home directory. The report lists nothing inside a library.
  5. `mail_store` (`Library/Mail`) and `message_store` (`Library/Messages`), one size each.
  6. `apple_intelligence_models`: one entry, the allocated size of the asset folders `/System/Library/AssetsV2/com_apple_MobileAsset_UAF_FM_*`, with the mark `not_supported_by_a_documented_interface` (owner decision of 2026-11-30): the location is an observation of the macOS 27 host, not an interface that Apple documents. A failed read is unavailable; on macOS 27.2 the system refuses the read of these folders (`permission_denied`).

  Each size of a path is a bounded scan with the consent gate of section 8 (250,000 names and 10 seconds for one path, 30 seconds for all the group sizes of one report). Without Full Disk Access, a photo library, the mail store, and the message store are not opened, and each is unavailable with `consent_required`. The other volumes need no consent. With no capacity domain of the volume, the volume groups are unavailable with `identity_changed`. **Sum.** The entries are added in the sequence above, each available value one time. An entry whose value would make the sum larger than the used capacity of the container (`disk.total_bytes` minus `disk.free_bytes` of the volume, which APFS reports for the container) is unavailable with `inconsistent_data` and the detail `group_sum_exceeds_used_capacity`, so the sum of the available group entries never exceeds the used capacity. The groups name disjoint paths and volumes, so no path is counted two times; a block that APFS clones share between two groups is counted in each of them, and the cap above bounds that error. A group is not reclaimable capacity, and a consumer does not add it to the available capacity or to a reclaim estimate. `svalnir report` shows the groups (`capacity.groups`); the window has no view of the capacity report.
- **Local snapshots.** The report reads the list of the local snapshots of the volume through two fixed system tools (owner decision of 2026-11-30): `/usr/bin/tmutil listlocalsnapshots MOUNT_POINT` and `/usr/sbin/diskutil apfs listSnapshots -plist MOUNT_POINT`. It runs no other tool, and it never deletes a snapshot. Each tool must be a regular file that user 0 owns and that the group and the others cannot write; else the tool is not run (`tool_not_trusted`). Each one runs with an empty environment with `PATH=/usr/bin:/bin:/usr/sbin:/sbin` and `LC_ALL=C`, a process group of its own, a time limit of 10 seconds, and an output bound of 256 KiB. The `tmutil` list has the Time Machine snapshots only (each line `com.apple.TimeMachine.DATE.local`), and the `diskutil` list has each APFS snapshot of the volume (the `SnapshotName` of each entry of `Snapshots`). The entry `disk.local_snapshot_count` is the number of the names that the two lists give together; when only `tmutil` gives a list, the count has the detail `time_machine_snapshots_only`. When neither tool gives a list, the entry is unavailable with the reason `transient_failure` and the detail of the failure of `tmutil` (`tmutil_not_started`, `tmutil_timeout`, `tmutil_failed`, `tmutil_output_not_supported`, `tmutil_output_too_long`, or `tool_not_trusted`), never a count of zero. The report also has `snapshot_list`: each snapshot with its name, its date from a Time Machine name as written (local time, `YYYY-MM-DD-HHMMSS`), and the tools that listed it, to 256 entries, the result of each tool, and the statement that a snapshot has no size in this reading. A snapshot can keep the blocks of a removed file; the list does not tell how many. `fs_snapshot_list` is not used: it needs superuser privileges and an entitlement.
- **Capacity history.** A bounded query of the stored `disk.available_bytes` samples of the volume in one window: at most 30 days and at most 10,000 rows, with the newest rows kept. The retention of the catalog store bounds the stored series. At each tick, the agent also stores `host.sleep_time_ns`, the cumulative sleep time of the host (section 6), read before the capacity collection: kind `counter`, unit `nanosecond`, scope `host`.
- **Growth by rule.** A record contains the sum of the unit reclaim estimates, the unit count, the inspection source, a comparison key and the completeness flag for each rule. The catalog accepts at most 256 rules per record and one record per hour **per source** (`RULE_TOTAL_INTERVAL_S`). The agent uses the active revision without mise (`scheduled`). The CLI uses the proposed configuration and reads mise (`manual`). A manual inspection requires an existing catalog to save its totals. Each write removes records older than 30 days (`RULE_TOTAL_RETENTION_S`), including totals from version 4.
  - The comparison key combines a digest of the rule declaration and revision, the sorted root set, the exclusions and the measurement limits with a separate estimate basis. A root covered by another search contributes no second measurement. For each root, it includes the original path bytes and the device and inode, or an absence marker. Project rules also bind configured search roots, layouts, activity settings and walk limits. The catalog stores no raw paths in the key. Adding a root, replacing a directory at the same path or switching between private and allocated bytes starts a new series.
  - Each source has its own series for each rule. An incomplete or failed measurement ends that series. Unreadable or truncated searches, unknown root identity, missing amounts and mixed estimate bases cannot establish a baseline. A cancelled inspection writes no record. Both time limits of the query are inclusive. A future measurement cannot enter the current report.
  - A series needs two complete measurements with the same scope and compatible basis after the most recent break in the window. A complete measurement with no units and zero bytes can start or end a series with either basis. Across a basis change only the final consecutive empty readings can start the new series. The change is the last estimate minus the first estimate in that series. If both sources qualify, use the series with the most recent end time. A tie selects `scheduled`. Each rule appears at most once. The report shows up to five positive changes, largest first, and adds a note above 5 GB. With no comparable series it reports insufficient data and gives no growth alert. The estimate does not measure a change in free space or authorize an action.
- **Time to a threshold.** The report uses the interval and warning threshold of the active revision. Only an absent revision selects the template. An explicit threshold overrides the configured value. An unreadable revision, missing current capacity, changed boot, stale last sample, or current capacity at or below the threshold suppresses the estimate. The capacity fields use version 6. A least-squares line through the newest part of the history that has no break. A break is an interval longer than three sample intervals, a change of boot or clock domain, or a sleep: the stored sleep readings before the earlier sample and after the later sample differ by more than the read tolerance of the clocks (10 ms), or one of them is absent. The samples before the newest break do not count. With fewer than 5 samples or less than 10 minutes after the break, with capacity that does not fall, or with capacity at the threshold or below it, the result is "no estimate" with a stated reason. The result always has `kind` `estimate`, `authorizes_action` false, the model, and the root mean square of the residuals as its uncertainty. The estimate prepares work and authorizes no action ([POLICY_SPEC.md](POLICY_SPEC.md)). It is in the agent library and not in `svalnir-core`, so the policy evaluation cannot read it.
- **Trash reading.** A bounded, read-only scan of the Trash of the user (backlog task `TRASH-01`; in code, not validated on a host): `~/.Trash` of the home directory of the account record, and, as a separate reading, the Trash of iCloud Drive (`Library/Mobile Documents/com~apple~CloudDocs/.Trash`) when it exists. Each reading has the number of top-level entries (with no `.DS_Store`), the allocated bytes, the private allocated bytes of [section 8](#8-file-inventory-and-cleanup-accounting) when the volume reports them, the number of examined names, the coverage, and the time of the scan. The label of each figure is "in Trash": the bytes are allocated storage that a removal from the Trash can return. They are not reclaimed capacity and not a reclaim estimate, and a consumer does not add them to the available capacity or to a reclaim estimate. The reading uses the consent gate of section 8 ("Consent-gated areas"): without Full Disk Access it opens neither Trash, and each one is unavailable with the cause `consent_required`. Without Full Disk Access, the reading of iCloud Drive exists when the iCloud Drive folder exists, because the reading does not look below that folder. A Trash that does not exist is unavailable with `absent`, and a Trash that cannot be read with `root_unavailable`. The scan of one location examines at most 250,000 names, opens at most 256 directory levels, and stops at the first name after 10 seconds; a reading that a bound stopped is partial, and each of its figures is a lower bound. An unavailable or partial reading is never zero. `disk`, `report`, the Headroom card of Overview, and the Startup volume card of Storage show it ([INTERFACES.md](INTERFACES.md) section 4); the window reads it at most one time in 60 seconds, on a background thread.

## 8. File inventory and cleanup accounting

[Apple's `stat` documentation][stat] distinguishes file length, allocated blocks, and preferred I/O size:

```text
logical_bytes = st_size
allocated_bytes = st_blocks * 512
```

Apply these meanings to validated supported file types and nonnegative values. `st_blksize` is an I/O hint; it is not the multiplier for `st_blocks`. VM page size and filesystem capacity block size are also unrelated to this conversion.

Directory metadata size is not its subtree total. A traversal produces an inventory and explicit aggregation convention:

- Entry totals count names within the declared root and traversal boundary.
- Object totals deduplicate confirmed hard-linked objects within a verified filesystem/mount identity.
- Sparse files can have logical length exceeding allocated storage.
- Symlinks are recorded as links under the rule's traversal policy, not silently followed into another scope.
- Mount boundaries, denied directories, changed entries, and cancellation remain visible in coverage.

File-object deduplication does not establish exclusive ownership of physical blocks. APFS clones and snapshots can retain shared storage; a surviving hard link or open reference can also prevent an entry removal from producing the expected capacity gain. Apple's APFS guidance describes shared clone blocks and sparse allocation. [Source][apfs-accounting] An ordinary metadata walk cannot prove exact exclusive extents or exact reclamation. Keep `exclusive_bytes` unavailable unless a reviewed backend establishes that quantity. Do not infer clone sharing from matching size or content alone.

The scanner has one such backend, the private-size backend for APFS. It is not validated on a host. It gives two separate quantities of the scan root (the unit): the **private allocated bytes**, which `scan.exclusive_bytes` reports, and the **complete-family shared bytes**. For each counted regular file, the scanner calls `getattrlistat(2)` relative to the open parent directory with `FSOPT_NOFOLLOW`, `FSOPT_PACK_INVAL_ATTRS`, and `FSOPT_ATTR_CMN_EXTENDED`, and reads `ATTR_CMN_FILEID`, `ATTR_CMNEXT_PRIVATESIZE` (the bytes that only this file uses), `ATTR_CMNEXT_CLONEID` (the clone family), and `ATTR_CMNEXT_CLONE_REFCNT` (the number of files that have the clone identity) of `<sys/attr.h>`. When the kernel refuses the request with `EINVAL` or `ENOTSUP`, the scanner sends the request again without `ATTR_CMNEXT_CLONE_REFCNT`, and does not send that attribute again in the same scan.

```text
private_allocated_bytes(unit)      = sum over counted objects of private_part(object)
complete_family_shared_bytes(unit) = sum over complete clone families of shared_part(family)
```

- **Private part.** For a regular file, `ATTR_CMNEXT_PRIVATESIZE`. For a dataless file, or a file whose private size is larger than its allocated size, the allocated size (`st_blocks * 512`). For a compressed file (`UF_COMPRESSED`), APFS does not count the compressed data in the private size: the private part is the allocated size when the clone count is 1, and 0 when the clone count is above 1 or not known; the result counts a compressed file with no clone count in `compressed_files_with_unknown_sharing`. For the root directory, each directory, and each symbolic link, the allocated size. An entry with no allocated size (a device, a socket, or a FIFO) adds 0, and the result counts it in `entries_without_allocated_size`.
- **Hard links.** An object with several names counts one time, and only when the scan finds each of its names (`st_nlink`) inside the unit. A unit of a layout with the `confined` hard-link policy is accepted with such objects only in that case ([CLEANUP_RULES.md](CLEANUP_RULES.md) section 6, "Hard links in a unit"); a unit of a layout with the `refuse` policy is refused at its first hard-linked file. In each other case the private part of the object is 0, it is not a member of its clone family, and the result counts it in `hard_linked_objects_with_names_outside`. A unit of a layout with the `shared` policy is accepted for a manual eviction also with an object whose name is outside the unit; such an object adds 0 to the reclaim estimate, and the measurement gives its allocated bytes apart as `linked_outside_bytes`, which is not a reclaim figure (backlog task `EXE-05`).
- **Clone families.** A file whose clone count is above 1 is a member of its family. The shared part of a member is its allocated size minus its private size; for a compressed member, it is its allocated size. A member with a shared part of 0 is a member, and the result counts it in `clone_members_without_shared_part`. A family is complete when the scan found at least as many members as the clone count. The shared part of a complete family is the largest shared part of its members, added one time. A family that is not complete adds nothing. The scan tracks at most 1,000,000 families; a member of a family above that bound adds nothing to the complete-family shared bytes, and the result counts it in `clone_families_not_tracked`.
- **Unavailable.** Both quantities are unavailable with a stable cause when the volume does not return `ATTR_CMNEXT_PRIVATESIZE` for a file, or refuses the request with `EINVAL` or `ENOTSUP` also without the clone count (`not_reported`, reason `unsupported`); when the call fails in another way (`query_failed`, reason `transient_failure`); when the call is refused (`permission_denied`); when the file is gone or the file identity of the call is not the identity of the `fstatat` measurement (`identity_changed`); or when a value is negative (`inconsistent_value`, reason `inconsistent_data`). A sum that overflows makes its quantity unavailable with `overflow`. An unavailable quantity is never 0. A partial scan gives a value of the measured part with partial coverage, as for the other totals.
- **Kind.** `scan.exclusive_bytes` has kind `estimate`. Both quantities are distinct from `logical_bytes` and from `allocated_bytes`, and their sum is not more than `allocated_bytes` of the same scan.

The private allocated bytes are the lower figure: they count no block that a clone shares. The reclaim estimate uses only this figure. The complete-family shared bytes are not a reclaim figure. The clone count of a family includes only the files that still have its clone identity: a clone that a write changed gets a new clone identity and can still hold the shared blocks of the family. Thus a family can be complete in the unit while a modified clone outside the unit, or a local snapshot, holds each of its shared blocks; the removal of the unit then frees none of them. The largest shared part of a complete family is not a lower bound of the blocks that its removal frees.

The private allocated bytes also do not prove reclamation. A local snapshot can keep each block of the unit. A hard link that the scan did not find, for example after a change, an open file descriptor, and a later change of a file can keep blocks or add blocks. The values are observations at the scan time, and a cleanup estimate that uses them keeps these limitations.

A cleanup estimate references the exact candidate identities, rule revision, acquisition interval, estimation method, and coverage. Report uncertain reclaimability as an estimate with explicit limitations or as unavailable. A numerical lower or upper bound requires evidence that it actually bounds the named quantity; a convenient sum is not a bound by declaration. The reclaim estimate of a rule unit that the scanner measured is the private allocated bytes of the unit, with the measure `private_allocated_bytes`, when that quantity is available. Otherwise it is the allocated bytes, with the measure `allocated_bytes`. The complete-family shared bytes are never part of the estimate. The measurement of the unit keeps the three values. No measure is a work charge.

A rule unit that is one regular file has the two quantities of that file. The scanner opens the parent directory, reads the metadata of the name with no symbolic link followed, and makes the quantities unavailable with `identity_changed` when the inode is not the inode of the measurement of the discovery or the object is not a regular file. The file is the only member of its clone family that the measurement finds, so the family is not complete and the complete-family shared bytes are 0; a file with more than one name has a private part of 0. The measurement does not materialize a dataless file.

The inspection of a rule (`clean inspect`, [INTERFACES.md](INTERFACES.md) section 4) measures each unit with the same scanner and reports both quantities. Its reclaim figure is the private allocated bytes when they are available, for each reclaim basis of a layout: a unit that shares blocks with a project through a clone, or that has a hard-linked file with a name outside the unit, does not count those blocks. Otherwise the figure is the figure of the basis: the allocated bytes as an upper estimate, or no figure. A CLI view that sums the complete-family shared bytes of several units shows the sum apart from the estimate, and the sum is not a reclaim figure. The figure does not merge a clone family whose members are in two units of one plan: each unit counts only its private part of that family.

`work_bytes` is a separate conservative admission charge defined by the rule and [POLICY_SPEC.md](POLICY_SPEC.md). For ordinary entries, the documented convention can use checked `max(logical_bytes, allocated_bytes)` aggregation. Hard-link and directory handling must follow the rule's explicit charge convention; optimizing display deduplication must not silently reduce an approved work bound. Unknown or unbounded charges block unattended dispatch. The convention of the unit measurement of this build: `work_bytes` is the allocated size of the unit directory plus the checked sum of `max(logical_bytes, allocated_bytes)` of each object below it, with an object of several names counted one time, at the first name that the scan reads; the item part is the number of names below the unit plus one for the unit, so each name of a hard-linked object is one item, as each name is one removal call. Only a unit of a layout with the `confined` or the `shared` hard-link policy can have such an object; with `shared`, an object with a name outside the unit is in `work_bytes` one time, because the removal of its names is work.

Moving entries to Trash records transferred entries and the chosen byte convention. It does not report reclaimed capacity. Cloud placeholders must not be hydrated merely to measure or classify them. FSEvents invalidate affected inventory regions; lost or coalesced events require the documented reconciliation strategy, not invented complete coverage. [Source][fsevents] This build has an FSEvents consumer in the agent, which is not validated on a host; [ARCHITECTURE.md](ARCHITECTURE.md) gives its rules.

### Scan bounds

A scan request has bounds (`ScanLimits` of `svalnir_agent::scan`): the deepest directory level, the most names that the scan examines, the lengths of the bounded lists, the most hard-linked objects that it tracks, an optional longest duration, and the worker count ("Parallel measurement" below). A bound that stops a part of the scan makes the coverage `partial`. The saved scan keeps the bounds of its request.

The longest duration (`max_duration`; backlog task `SCAN-05`, in code, not validated on a host) is measured on the scan clock of the caller from the start of the scan: on its monotonic timeline when the clock gives a monotonic time at both points, else on its wall clock, else on the clock of the process. A time that goes back counts as no time. With a limit, the scan reads the clock before each name. When the duration is at or above the limit, the scan stops as it stops at the entry limit: the completion is `deadline_reached`, the directory in which it stopped is a region with the cause `deadline` (kind `incomplete`, reason `not_collected`), each open directory keeps the totals that it has and is partial, and the result has the totals of the measured part. With no limit, the scan reads the clock only at its start and at its end. `scan --max-duration` and the `max_duration` argument of the MCP `scan` tool give the limit ([INTERFACES.md](INTERFACES.md) section 4 and section 17). The window scan of Storage and the unit measurements of the cleanup rules set no limit; the discovery of a rule has its own time limit, which cancels its unit measurement.

### Directory listing

Backlog task `SCAN-03` (owner decision of 2026-11-30: in the first release; in code, not validated on a host). On macOS the scanner reads the entries of each open directory in batches with `getattrlistbulk(2)` on the directory descriptor, in place of `readdir` and one `fstatat` for each name. One call fills a buffer of 32 KiB with the records of a batch of entries. The request has `ATTR_CMN_RETURNED_ATTRS`, `ATTR_CMN_NAME`, `ATTR_CMN_DEVID`, `ATTR_CMN_OBJTYPE`, `ATTR_CMN_MODTIME`, `ATTR_CMN_CHGTIME`, `ATTR_CMN_ACCTIME`, `ATTR_CMN_OWNERID`, `ATTR_CMN_FLAGS`, `ATTR_CMN_FILEID`, and `ATTR_CMN_ERROR`, and the file attributes `ATTR_FILE_LINKCOUNT`, `ATTR_FILE_ALLOCSIZE`, and `ATTR_FILE_DATALENGTH` of `<sys/attr.h>`, with no option. The scanner parses each record by the returned attribute set and checks each read against the length of the record.

A record gives the metadata of `fstatat` with `AT_SYMLINK_NOFOLLOW` for its entry: `st_size` is `ATTR_FILE_DATALENGTH`, `st_blocks` is `ATTR_FILE_ALLOCSIZE` rounded up to units of 512 bytes, and `st_dev`, `st_ino`, `st_nlink`, `st_uid`, `st_flags`, and the three times are the common attributes. The scanner measures an entry with `fstatat` as before when its record has an error or does not have each of these attributes, and for each directory (at a mount point a record describes the covered object, and the scanner opens and compares each directory anyway), each compressed file (`UF_COMPRESSED`), each object with more than one name, so that hard-link deduplication keeps the identity of `st_ino`, and each record whose device is not the device of the scan root. When the first call for a directory fails, for example on a volume that does not support the call, the scanner sets the offset of the directory to its start and reads it with `readdir` and `fstatat`. Each open directory of a bulk listing holds its buffer until its last batch is read. Another system uses `readdir`.

The traversal, the regions, the categories, the bounds, and the hard-link counting do not change. The private allocated bytes keep their source: a `getattrlistat(2)` call for each counted regular file, as above. One difference is the time of a measurement: a record measures the entry when the batch is read, which can be before the scan enters the folders that the batch lists earlier, so an entry that is removed after the listing is in the totals as the listing saw it, where the per-entry method records a `disappeared` region. The parity tool of `svalnir-bench` compares the result digests of the two methods ([VALIDATION.md](VALIDATION.md) section 10, "Scan benchmark and parity"); `run_scan_with_listing` of `svalnir_agent::scan` selects the method.

### Parallel measurement

Backlog task `SCAN-04` (owner decision of 2026-11-30: in the first release; in code, not validated on a host). The worker count (`workers` of `ScanLimits`) is a bound of the request: from 1 to 8 (`MAX_SCAN_WORKERS`); the scan refuses a larger count (`ScanError::LimitTooLarge`), and reads 0 as 1. With one worker the scan runs on its own thread only. With more, the scan makes a pool of that many threads (`rayon`) for the length of the scan, and the scan thread keeps the traversal and the aggregation in the sequence of a scan with one worker:

1. The scan thread reads a batch of up to 64 entries from the listing of the current directory. The batch is smaller when fewer names remain below the entry limit, and the open directories of the stack hold at most 4,096 entries of batches at one time.
2. The pool measures each entry of the batch in parallel, relative to the open directory: `fstatat` for each entry that the listing does not describe exactly, and the private-size attributes of each regular file on the device of the root that is not dataless, while the private allocated bytes are available. A request with `ATTR_CMNEXT_CLONE_REFCNT` that the kernel refuses is sent again without it, as on one worker. A batch of fewer than 4 entries is measured on the scan thread.
3. The scan thread then takes the entries of the batch one at a time, in the sequence of the listing, and examines each as the scan with one worker does. It opens each directory itself.

So the totals, the hard-link deduplication, the private allocated bytes, the regions, the categories, and the bounded lists equal those of one worker, and the result digest does not include the worker count. The scan thread reads the cancellation token, the entry limit, and the longest duration before each entry; each pool thread reads the token before each entry of its part of the batch, and the scan returns only after the pool has ended its work on the batch. The pool threads do not read the clock, so a scan with a longest duration can measure one batch after the limit before the scan thread stops. One difference is the time of a measurement: an entry of a batch is measured before the scan thread examines the entries before it, as a bulk listing does ("Directory listing" above).

The default is 1. The agent uses one worker for each scan, so it stays at one worker in a resource emergency, and so do the window scan of Storage and the unit measurements of the cleanup rules. A scan that the user starts with `scan`, also through the `scan` tool of `svalnir mcp`, which runs that command in its own process, uses the smaller of 4 and the number of processors that the system reports, and `scan --workers N` sets the count ([INTERFACES.md](INTERFACES.md) section 4). The scan method `parallel` of `svalnir-bench` is a bulk listing with 4 workers, for the parity tool ([VALIDATION.md](VALIDATION.md) section 10).

### Directory index

Backlog task `SCAN-07` (owner decision of 2026-11-30: the bound is 200,000 directories for each scan; in code, not validated on a host). A scan request can ask for an index of its directories (`max_indexed_directories` of `ScanLimits`, from 0 to 200,000; 0 is no index). The scan then keeps the directories with the largest allocated size, at most that number, and gives each one:

- the position of its parent in the index (none for the root) and its name, with each byte of the name;
- the logical and allocated totals and the entry count of its subtree, the values that the scan gives the directory;
- the logical and allocated bytes and the count of its direct names that are not directories ("direct files");
- the count of its direct names that are directories;
- the modification time of the directory object, its storage category when the scan has a classifier, and its coverage;
- the inode number of the directory object and the sums of the names below it, for an incremental scan ("Incremental scan" below).

The selection keeps the directories in the order of the allocated size from the largest, then the depth from the root, then the path; the index then has the root first and each directory after its parent. A directory is never smaller than a directory below it and is nearer to the root, so the parent of each kept directory is also kept, and the index is a tree from the root. The scan counts each directory above the bound in `omitted`. A direct child directory that is not in the index is outside the bound, or the scan did not open it (a region); a view of the index says that it has no record of that directory and does not show a size of zero for it. The index is an aggregate of the scan, and it has no file names.

The saved scan (schema version 12, with no migration) has the summary of the index (`directory_index`: the bound, the count of kept directories, and `omitted`, or null when the request asked for no index). The rows of the index are in the table `scan_directory` of the catalog store (version 4), keyed by the scan identifier, and the deletion of a scan record deletes its rows. When the size limit of the catalog store refuses the rows, the record is saved with no index, and a reader finds no row of its index. A reader refuses a saved scan of another schema version and its index. The window scan of Storage and `scan --save` ask for an index of 200,000 directories.

### Two-phase scan

Backlog task `SCAN-06` (in code, not validated on a host). A scan request can name deferred folders (`deferred` of `ScanRequest`): the scan does not open a child directory of a deferred folder in its first phase. At the end of the first phase, the scan gives the observer a provisional result: the totals of all other entries, with the mark `provisional` in `phase`, partial coverage, and one region with the cause `deferred` (kind `incomplete`, reason `not_collected`) for each deferred directory, which is the list of the open regions. In the second phase, the scan opens each deferred directory again from the root, one name at a time and with no symbolic link followed, compares each directory with the object of the first phase, and measures it. A directory that is gone or that is another object is a region with its cause. The second phase adds each deferred subtree to the totals of the directories above it, and the final result has the phase `final` and no region with the cause `deferred`. The traversal, the hard-link deduplication, the categories, and the bounds are those of one phase, so the final totals equal the totals of a scan with no deferred folder when nothing changes during the scan. The first phase examines the names after a deferred directory before the content of that directory, so an object with several names can count at another first name than in one phase: its bytes then count in another directory, category, and list entry, and only the totals of the root stay equal. A deferred directory that the second phase does not open counts its own object in its category and as a recognized location, as a directory that one phase does not open. The entry limit, the longest duration, and the cancellation apply to the two phases together; a scan that stops in the first phase does not start the second, and each deferred directory is then a region with the cause of the stop.

The directories above a deferred directory give their records to the observer, to the bounded lists, and to the directory index only at the end of the second phase, with the final totals. The window scan of Storage defers the children of `~/Library/Containers` when that folder is below the root of the scan (`default_deferred_folders` of `svalnir_agent::scan`). No other scan defers a folder.

### Incremental scan

Backlog task `SCAN-08` (owner decision of 2026-11-30: a stored FSEvents event identifier is permitted for the saved scan of the window only; in code, not validated on a host). An incremental scan of a root measures again only the directories that changed after a saved scan of the same root (the base), and takes each other subtree from the directory index of the base. Only the window scan of Storage is an incremental scan. `scan --save` and each other scan are full scans, and they record no event identifier.

**Event start.** Immediately before its walk, the window scan reads the current FSEvents event identifier (`FSEventsGetCurrentEventId`) and keeps it in the result (`change_basis`: `event_id`, and the digest of the classifier context of the request, or null with no classifier). The saved scan of the window stores it with the identity of the volume that the result already has (`volume`). The candidate catalog of the agent stores no event identifier ([ARCHITECTURE.md](ARCHITECTURE.md) section 5).

**Sums of an index row.** Each row of the index has the inode number of the directory object and, as JSON text, the sums of the names below the directory: the counts of files, directories, symbolic links, and other entries; the allocated bytes below the directory object; the evidence counts of shared storage; the counts of recognized locations and of mount boundaries; the logical bytes, the allocated bytes, and the names of each storage category; and the logical bytes, the allocated bytes, and the files of each personal kind. A row of a directory above a deferred directory of a two-phase scan has the sums of its names from the two phases, a partial row has no sums, and a sum that overflowed gives no sums.

**Base.** The base is the newest saved scan of the root, by start time, with the schema version of this build. The scan is a full scan, with the reason in the result, when one of these conditions is true:

- The catalog store has no saved scan of the root with this schema version (`no_base`). An incompatible saved-scan schema cannot supply a base. Both catalog versions 4 and 5 can supply the same saved scan and index ([INTERFACES.md](INTERFACES.md) section 2).
- The base did not finish, has partial coverage, has a region, or is provisional (`base_not_complete`).
- The base has no `change_basis` (`no_event_start`), or no index row has sums (`no_index`).
- The limits of the request are not the limits of the base (`other_limits`).
- The volume is another one: the volume UUID of the base or of the request is unknown or different, or the device number or the object of the root is different (`other_volume`).
- The digest of the classifier context is different (`other_classifier`).
- The event history from the base is not complete (below).

**Event history.** The window starts an FSEvents stream on the root with the event identifier of the base as `sinceWhen`, and reads the historical events until the event with `kFSEventStreamEventFlagHistoryDone`. The scan is a full scan when an event has `kFSEventStreamEventFlagMustScanSubDirs`, `kFSEventStreamEventFlagUserDropped`, `kFSEventStreamEventFlagKernelDropped`, `kFSEventStreamEventFlagEventIdsWrapped`, `kFSEventStreamEventFlagRootChanged`, a mount, or an unmount; when an identifier goes back; when the bounded inbox of the adapter loses events; when more than 100,000 directories changed; when the stream does not start; and when the end of the history does not come in 30 s. The reasons have the names of the reconciliation reasons of the candidate catalog (`must_scan_subdirectories`, `events_dropped`, `event_ids_wrapped`, `root_changed`, `mount`, `unmount`, `events_lost`), and `too_many_changes`, `history_unavailable`, and `history_timeout`. A cancellation of the scan stops the read. Each other event marks its directory as changed; the path of the root with its symbolic links resolved is replaced by the root as given, and an event outside the root is ignored.

**Reuse of a subtree.** The walk reads the root and each directory that it does not reuse as a full scan does. It reuses a directory D below the root, and does not read its names, when each of these conditions is true:

- The base index has a row with the path of D, with sums, with complete coverage, and with the inode number of the directory object that the walk measured.
- No changed directory is D or is below D.
- When the scan has a classifier, no changed directory is at or below the directory N levels above D, where N is the largest count of names of a layout of the classifier: a marker question of the classifier reads up to N levels above a directory. A level above the root counts as the root.
- No directory from the root to the parent of D has the name of an application bundle or of a labeled directory ("Labels of special items").
- The consent gate closes no guarded area and leaves out no guarded folder below D.

The walk opens D before the reuse, as for a directory that it reads, so the consent gate, the depth and descriptor bounds, the identity check, and the classifier apply to D itself. A changed directory that the base index did not keep is measured with its subtree, because no row can be reused for it.

**Merge.** A reused directory adds the totals of its row and its sums to the totals of the scan, of each directory above it, of the categories, of the personal kinds, of the entry kinds, and of the evidence of shared storage. The directory itself is a candidate of the list of the largest directories, of the recognized locations, and of the labeled items, as a measured directory is. Each row of the base index below it is a candidate of the new index, and the directories below it that the base index did not keep count in `omitted`. The observer gets the record of the reused directory as a finished directory, and no record of the names below it; `entries_examined` counts only the measured names. These rules state where the result can differ from a full scan:

- The bounded lists (the largest files, the largest directories, the largest files of each kind, the recognized locations, and the mount boundaries) take the entries of the base lists that are below a reused directory, with the measured entries. A list can omit an entry of a reused subtree that the base list did not keep.
- The walk does not know the objects below a reused directory. An object with names below a reused directory and in a measured directory can count one time more than in a full scan.
- The private allocated bytes of a scan that reuses a subtree are unavailable, with the cause `from_index`.
- The marker questions of the classifier above the root are not in the event history: a reused subtree keeps the categories of the base when a marker above the root changes.

With no hard link across the border of a reused subtree and no marker change above the root, the totals, the category totals, and the kind totals are those of a full scan.

**Result.** `index_reuse` of the result is `not_requested` for a scan that asked for no base, `full` with the reason, or `reused` with the identifier of the base, the time at which the base finished (the age of each reused part), the count of reused directories, the names and the logical and allocated bytes from the index, and the largest reused directories (at most `max_largest_directories`). The base of an incremental scan can be an incremental scan: the event history confirms each reused part from the event start of the base, so the age of the base is the age of the evidence.

### Storage categories

Owner decision of 2026-11-30: the first release attributes each counted object of a scan to one storage category of a closed list. This section defines the list, its accounting, and the classifier. This build has the classifier in the `storage` module of `svalnir-core` and the category totals in the scan result, which are not validated on a host. `svalnir scan` asks for the categories; the Storage screen of the GPUI client does not show them yet, and its breakdown is by directory.

The list has a version, which is `1` for the table below. Each category has a stable identifier, which is the serialized spelling, a display name, and a definition. A change of an identifier or of a definition, an added category, and a removed category each make a new version. A saved scan records the version of its list, and the totals of two versions are not comparable.

| Order | Identifier | Display name | Definition |
| --- | --- | --- | --- |
| 1 | `applications` | Applications | An application bundle in an application folder (`/Applications`, `/System/Applications`, `~/Applications`), and the data that an application keeps in the Library of the user (`Application Support`, `Containers`, `Group Containers`) |
| 2 | `developer_data` | Developer data | Installed toolchains, SDKs, simulators, and the other data of developer tools (for example `~/Library/Developer`, the installs of a version manager, a local model store), and the content of a configured project search root ([CLEANUP_RULES.md](CLEANUP_RULES.md) section 4) |
| 3 | `build_output` | Build output | A directory with the name and the marker entries of a layout of `project.dependency-directory`, and a project directory of Xcode `DerivedData`. The classifier uses the names and the marker entries only, and not the other checks of the rule, so a `build_output` directory is not always a unit of the rule |
| 4 | `caches` | Caches | A cache directory of a producer or of an application: `~/Library/Caches`, the `Library/Caches` directory of a container, and the documented cache directory of a package manager or of a build tool |
| 5 | `container_storage` | Container storage | The disk images and the data directories of a container engine or of a virtual machine tool |
| 6 | `documents` | Documents | The `Desktop`, `Documents`, and `Downloads` folders of the home directory |
| 7 | `pictures` | Pictures | The `Pictures` folder of the home directory, with each photo library in it |
| 8 | `media` | Media | The `Movies` and `Music` folders of the home directory |
| 9 | `cloud_folders` | Cloud folders | The local content of the cloud folders of the user: `~/Library/Mobile Documents` and `~/Library/CloudStorage` |
| 10 | `trash` | Trash | The Trash of the user: `~/.Trash`, and the Trash folder of the user on another volume |
| 11 | `system` | System | The fallback for an object outside the home directory that no location contains |
| 12 | `other` | Other | The fallback for an object in the home directory that no location contains |

These rules apply:

- **One category.** Each counted byte and each counted name has exactly one category. For each of the three measures of a scan (logical bytes, allocated bytes, and entries), the sum of the category totals is equal to the total of the scan.
- **Path only.** A classifier assigns the category from the path of the object relative to the scan root, the home directory, and the configured search roots, and from the presence of marker entries. It opens no file and reads no content. For a marker, it reads the metadata of a name, or for a marker pattern at most the first 4,096 names of one directory, relative to a directory that the scan has open; for a marker that is a path, it opens each directory on that path relative to the directory before it, and for the root it opens the directories above the root with `..` (at most three). It follows no symbolic link. A pattern marker after the first 4,096 names is not found, so a generated directory in a very large project directory can keep the category of its parent, although the walk of the rule finds the marker. A dataless object is counted as each other measure counts it and is not hydrated.
- **Precedence.** A location is a path that a definition of the table names. The deepest location that contains an object gives its category: a `node_modules` directory in `Documents` is `build_output`, a `Library/Caches` directory in a container is `caches`, and a project search root in `Documents` is `developer_data`. When two categories name the same path, the category that is earlier in the table wins. An object that no location contains has the fallback category: `other` in the home directory, and `system` outside it.
- **Hard links.** For the two byte measures, an object with more than one name is counted one time, as the inventory counts it, in the category of the first name that the scan reads. The entry measure counts each name, in the category of that name.
- **Coverage.** A region that the scan did not measure has no category. It is reported with the regions of the scan, and it is not `other` and not `system`. The capacity that a scan does not explain is the separate figure of section 7.
- **Trash.** The bytes of `trash` are allocated storage that a removal from the Trash can return. They are not reclaimed capacity and not a reclaim estimate.
- **No authority.** A category is an attribution for a person. It is not a policy input, it is not a root of a cleanup rule, and it never permits a removal. A cleanup rule keeps its own roots, markers, and checks ([CLEANUP_RULES.md](CLEANUP_RULES.md)).
- **Unavailable.** A category total of a scan with partial coverage has the coverage of the scan. A total that cannot be made is unavailable, not zero.

[DESIGN.md](../DESIGN.md) section 2 gives each category its color, in the order of this table.

#### Classifier rules

The classifier is a pure function of the path, the context, and the answers about marker entries. Each rule has a stable identifier (the category identifier, a dot, and a name, for example `caches.user_library`), a matcher, a kind (the object at the path, a directory, or a regular file), a category, a label, a one-sentence explanation, and a confidence (`high`, `medium`, or `low`). The matchers are:

- **Home path.** A path relative to the home directory. A name `*` matches each one name, for example `Library/Containers/*/Data/Library/Caches`.
- **Absolute path.** For example `/Applications`.
- **Trash of a volume.** `/Volumes/*/.Trashes/UID`, with the user ID of the scanning process.
- **Search root.** Each configured project search root ([CLEANUP_RULES.md](CLEANUP_RULES.md) section 4), as one rule, `developer_data.search_root`.
- **Layout.** The directory names and the project markers of a layout of `project.dependency-directory`, with its inner marker when it has one, for each built-in layout and each layout of `[[cleanup.projects.layouts]]`. The identifier is `build_output.` and the layout name; a configured layout adds its position, for example `build_output.user-configured.1`. The first name can be a pattern, which never matches a name that the walk of the rule skips. The project marker is in the directory that holds the first name, and the inner marker is in the directory. A layout with no project marker matches nothing.
- **Extension.** A regular file with a name extension, for example `vmdk` for `container_storage`. A name that starts with its only `.` has no extension.

Path names and extensions are compared with the case of ASCII letters ignored, as on a volume that ignores case. Layout names and markers are compared with the case kept, as the rule compares them. A path is read lexically: an empty name and `.` are ignored, and `..` removes the name before it; the classifier does not resolve a symbolic link or a firmlink, so a root given through another path to the home directory is not recognized as the home directory. With no known home directory, the fallback category is `other`.

For the scan root, the path rules apply to each name of its path, and a layout applies to the root itself, with the directories above it as the project directory. A layout does not apply to a directory above the root. Below the root, each directory and each other object is placed from its parent: a child that no rule matches has the category of its parent, except that the fallback becomes `other` at the home directory.

The built-in table has 67 rules. The table is data of the code (`svalnir_core::storage::BUILTIN_RULES`); a change of a rule identifier or of the category of a rule is a change of the classifier, and a change of the definition of a category is a new list version.

#### Category totals of a scan

A scan request can carry the context of the classifier: the home directory of the account record (`svalnir scan` uses `HOME` when the record cannot be read), the user, the configured search roots, and the layouts. The traversal places the root from its path and each directory below it from its parent, and adds each counted object to one category: the logical and the allocated bytes for the first name of an object, and one entry for each name. The allocation of the root directory object goes to the category of the root. The result has `categories`:

- `availability` `available`, with `list_version`, `totals` (one row for each category of the list, in the order of the table, with `logical_bytes`, `allocated_bytes`, and `entries`), `locations`, and `locations_omitted`.
- `availability` `unavailable`, with `cause` `not_requested` (the request had no context, for example the measurement of a rule unit) or `inconsistent`: the scan compares the sum of each measure with its total at the end, and a sum that differs, or a sum that overflows, gives no totals.

A recognized location is an object at a path that a rule names, when the location that contains it has another rule: a `node_modules` directory below another `node_modules` directory of the same layout is not listed again. Each location has its path, its rule identifier, the label, the category, the confidence, the logical and the allocated bytes of the object and of each counted object below it, the counted names below it, and its coverage. A directory that the scan did not open has only its own allocation and the coverage `partial`. The list has the largest locations by allocated bytes, at most `limits.max_recognized_locations` (default 100, at most 10,000); `locations_omitted` counts the others. The version of the saved scan result is 6 (version 4 adds the consent-gated regions, version 5 the large-file readings below, and version 6 the modification time of each large directory); a saved scan of another version is not read, and there is no migration.

#### Large-file review

Each entry of the bounded list of the largest files of a scan has three readings for a review by a person:

- **Kind.** `video`, `audio`, `image`, `pdf`, `archive`, `document`, `model`, `virtual_machine`, or `other`, from the name extension only (the bytes after the last `.`, with the case of ASCII letters ignored; a name that starts with its only `.` has no extension). The tables are data of the code (`svalnir_core::storage::FileKind`). The kind reads no content.
- **Modification time.** `st_mtime`.
- **Access time.** `st_atime`, a separate reading. The volume can update it late or not at all (for example with a mount option that keeps it), so it is evidence for a person only. It is not a policy input, it is not a filter of a command, and it permits nothing.

A filter of the review selects entries of that bounded list: one or more kinds, a smallest allocated size, and an age of the modification time. A file with no modification time does not match an age filter. A large file that is not in the bounded list is not in a review; the list length is `limits.max_largest_files`. This build has the readings in the scanner and the filters in `svalnir scan` and `svalnir report --scan`. The section "Largest items" of the Storage screen shows the kind and the modification time of each listed file and has no filter yet.

Each entry of the bounded list of the largest directories has the modification time `st_mtime` of the directory object: the last change of its list of names, not of the content below it, and not a policy input. The list length is `limits.max_largest_directories`. The result digest does not include this time, so the digests of two fixture directories of one seed stay equal. The saved-scan schema version is 11, with no migration: version 6 added this time (backlog task `STOR-05`), version 7 the longest duration of the bounds ("Scan bounds" above, backlog task `SCAN-05`), version 8 the worker count of the bounds ("Parallel measurement" above, backlog task `SCAN-04`), version 9 the directory index ("Directory index" above), version 10 the label and the bundle rows of the large-file list ("Labels of special items" below, backlog task `STOR-07`), and version 11 the totals of personal files by kind ("Totals of personal files by kind" below, backlog task `STOR-08`).

#### Labels of special items

Backlog task `STOR-07` (in code, not validated on a host). An entry of the bounded list of the largest files can have a label (`label`) for a review by a person. The labels are data of the code (`svalnir_core::storage::ItemLabel`):

| Label | Display name | Object |
| --- | --- | --- |
| `restore_image` | Restore image | A regular file with the extension `ipsw` |
| `virtual_machine_bundle` | Virtual machine | A directory with the extension `utm` (UTM), `pvm` (Parallels Desktop), or `vmwarevm` (VMware Fusion) |
| `unfinished_download` | Unfinished download | A regular file with the extension `crdownload`, `part`, or `partial`, or a directory with the extension `download` (the folder of a download that Safari did not finish) |
| `macos_installer` | macOS installer | A directory with the extension `app` whose `Contents/Info.plist` has a `CFBundleIdentifier` that starts with `com.apple.InstallAssistant.` |

The extensions are compared with the case of ASCII letters ignored, as for the kind. A file label reads no content. For a directory with the extension `app`, the scan reads `Contents/Info.plist` with no symbolic link followed in the last name, up to 1 MiB, as the application inventory reads it ("Application inventory" below); a file that is absent, larger, or not a property list gives no label and no error.

A directory with a bundle label (`virtual_machine_bundle`, `unfinished_download`, or `macos_installer`) is one row of the large-file list: its logical bytes, its allocated bytes (with the directory object), and its counted names (`entries`) are the totals of its subtree, its modification time is `st_mtime` of the directory object, and it has no access time and a link count of 1. A row of a file has no `entries`. The files below a bundle directory are not rows of the list, and a directory below a bundle directory gets no bundle label. The bundle directory stays a row of the list of the largest directories too. A Trash plan of saved scan entries ([INTERFACES.md](INTERFACES.md) section 4, `clean plan --mode trash`) binds such a path one time, as a directory with its counted names. A directory that the scan did not open, and a directory above a deferred directory, is not a bundle row. A label is an attribution for a person: it is not a policy input, it is not a root or a unit of a cleanup rule, and it permits nothing.

**Installer review.** A filter of the review (`--installers`) selects the entries of the bounded list that are installer images or device software updates: a file with the extension `dmg`, `pkg`, `iso`, `xip`, or `ipsw`, an entry with the label `macos_installer`, and an entry below a folder of device software updates of the home directory: `Library/iTunes/iPhone Software Updates`, `Library/iTunes/iPad Software Updates`, and `Library/iTunes/iPod Software Updates`. The filter reads the saved scan only, and it combines with the other filters.

#### Totals of personal files by kind

Backlog task `STOR-08` (in code, not validated on a host). A scan request can ask for the totals of personal files by kind with `limits.kind_files`: a number asks for them and is the length of the list of each kind (at most 10,000), and `null` (the default) asks for none. `svalnir scan` and the scan of the Storage screen ask for them with a length of 50. The six kinds are data of the code (`svalnir_core::storage::PersonalKind`). They come from the name extension only, with the rules of the kind of the large-file review ("Large-file review" above), and read no content:

| Kind | Display name | Files |
| --- | --- | --- |
| `video` | Video | The kind `video` |
| `image` | Images | The kind `image` |
| `audio` | Audio | The kind `audio` |
| `archive` | Archives | The kind `archive`, except an installer image |
| `installer_image` | Installer images | The extension `dmg`, `pkg`, `iso`, `xip`, or `ipsw` |
| `document` | Documents | The kind `document` or `pdf` |

The scan adds each counted regular file whose name has the extension of a kind to that kind: its logical bytes and its allocated bytes, as two separate sums that are never added together, and one file. A hard-linked object counts one time, for its first name. A file below a directory with a bundle label ("Labels of special items" above) does not count. The result has `kinds`:

- `availability` `available`, with `totals`: one row for each kind, in the order of the table, with `kind`, `logical_bytes`, `allocated_bytes`, `files`, `largest` (the largest files of the kind by allocated bytes, largest first, at most `limits.kind_files`, each with the readings of an entry of the large-file list), and `largest_omitted` (the files of the kind that are not in `largest`).
- `availability` `unavailable`, with `cause` `not_requested` (the request did not ask) or `overflow` (a sum of a kind overflows, so no totals are reported).

The totals are the totals of the measured part: with the coverage `partial`, a file of a region that is missing is not in them, and the provisional result of a two-phase scan has no file of a deferred directory. The kinds are not a partition of the scan total: a file of no kind is in no row. The result digest does not include the kinds. A kind is an attribution for a person: it is not a policy input, it is not a root or a unit of a cleanup rule, and it permits nothing.

#### Device backups

Backlog task `STOR-07` (in code, not validated on a host). A report lists each device backup folder: each directory in `Library/Application Support/MobileSync/Backup` of the home directory. For each folder it gives the folder name and, from the `Info.plist` file of the folder, the device name (`Device Name`), the system version (`Product Version`), and the date of the last backup (`Last Backup Date`). The report reads `Info.plist` with no symbolic link followed, up to 4 MiB. A value that is absent or not of the expected type, a file that is absent, larger than the bound, or not a property list, gives "unknown" for that value, not an error. The list has at most 256 folders, and the report counts the others in `omitted`. The report opens no other file of a backup and measures no size.

`Library/Application Support/MobileSync` is the consent-gated area `device_backups` ("Consent-gated areas" below). Without Full Disk Access (the probe result "not granted" or "unknown"), the report does not open the area: it is unavailable with the cause `consent_required` and the area, not an empty list. A backup folder that is absent gives an empty list; a folder that the system refuses gives the cause `permission_denied`. A device backup is personal data: the report only lists it. A backup folder is never a unit of a cleanup rule and never a target of a plan that the report makes; the report makes no plan.

#### Consent-gated areas

macOS guards the data of some applications in the home directory with a privacy control that only Full Disk Access opens. A scan never causes a privacy prompt for these areas. When the scanning process does not have Full Disk Access, the scan does not open a directory of an area of the table below: it reads the metadata of the directory name in its parent, counts the directory object as each other measure counts it, and records the directory as a region with the cause `consent_required` and the area name, and continues. The region makes the coverage partial; its content is not zero bytes, and it has no storage category. A scan root in such an area does not start: the scan fails with `consent_required` and opens nothing.

| Area | Path relative to the home directory |
| --- | --- |
| `mail` (Mail) | `Library/Mail` |
| `messages` (Messages) | `Library/Messages` |
| `safari` (Safari) | `Library/Safari` |
| `icloud_drive` (iCloud Drive) | `Library/Mobile Documents` |
| `photos_library` (Photos library) | `Pictures/*.photoslibrary` |
| `calendars` (Calendars) | `Library/Calendars` |
| `contacts` (Contacts) | `Library/Application Support/AddressBook` |
| `device_backups` (Device backups) | `Library/Application Support/MobileSync` |
| `containers` (Application containers) | `Library/Containers` |
| `group_containers` (Group containers) | `Library/Group Containers` |
| `cloud_storage` (Cloud storage) | `Library/CloudStorage` |
| `trash` (Trash) | `.Trash` |

The home directory is the home directory of the account record of the user, not `HOME`; when the record cannot be read, `svalnir scan` and the window use `HOME`. The names are compared with the case of ASCII letters ignored. Since macOS 14, a read of the data of another application in `Library/Containers` or `Library/Group Containers` asks the user, and a read in the folder of a cloud storage provider (`Library/CloudStorage`) can make the provider fetch a file, so the three are gated areas. A path through the data volume (`/System/Volumes/Data/Users/...`) is the same path as the path through the firmlink. A name of the home directory path that is not ASCII matches a name that differs from it, because the account record and a path can hold the same name in two Unicode normalization forms; the gate then closes in doubt. For a scan root with a symbolic link in its path, the gate compares the path with each link resolved, so a link to the home directory does not hide an area. The state of Full Disk Access comes from the capability probe of [section 13](#13-capabilities-and-source-support) (`privacy.full_disk_access`): a refused read of a protected location is "not granted", a read with no refusal is "granted", and no result is "unknown", which the scan treats as not granted. The probe reads only the protected locations of the probe, which macOS refuses with no prompt. This build has the gate in the scanner, in `svalnir scan`, and in the window scan of Storage, which are not validated on a host. A caller that measures a rule unit sets no gate. The gate also has the guarded folders that macOS guards with a consent prompt of each folder: `desktop` (Desktop), `documents` (Documents), and `downloads` (Downloads), which are the directories of these names in the home directory. A scan opens such a folder only when the choice of `[scan].guarded_folders` of the configuration in effect includes it ([POLICY_SPEC.md](POLICY_SPEC.md) section 3, "Guarded folders of a scan"); with no choice, each one is left out. The scan records a folder that the choice leaves out as a region with the cause `left_out` and the name of the folder in `area`, with or without Full Disk Access, as for a gated area: the region makes the coverage partial, and its content is not zero bytes. A scan root that is a guarded folder or a directory in one opens it: the user asked for that folder. The cause `left_out` is of the class `incomplete`, with the reason `not_collected`. This build has the choice in the scanner (`ConsentGate::left_out`), in `svalnir scan`, and in the window scan of Storage (backlog task `ACC-04`), which are not validated on a host.

#### Duplicate files

A duplicate detection finds the groups of regular files that have the same content (backlog task `DUP-01`; in code, not validated on a host). The detection is read-only. It opens each file for reading only and follows no symbolic link at the last name of a path. It changes no file outside the state directory. It runs on a worker thread, it has bounds, and the caller can cancel it.

The source of the files is one of these:

- A root directory that the user names. The detection walks the root with the scanner of this section: the walk stays on the device of the root, follows no symbolic link, does not read a dataless directory, and applies the consent gate and the guarded folders of "Consent-gated areas" above. Each region of the walk is a region of the result, and makes the result partial.
- The large files of a saved scan (`largest_files`). The detection measures each file again. A file that is absent or that is a different object than at the scan is not a candidate.

A file is a candidate only when each of these is true:

- It is a regular file, and its logical size is at or above the minimum size (default 1 MiB, at least 1 byte).
- Its link count is 1. The removal of one name of a hard-linked file returns no storage, so such a file is not a candidate.
- It is not dataless: the detection does not start a download.
- The catalog of protected file locations does not protect it. A protection that is not known also makes it not a candidate.
- It is not in a Trash: no component of its path is `.Trash` or `.Trashes`. The Trash can be emptied, so a copy there is never the copy that stays.
- No directory from its parent to `/` has the name `.git` or holds a `.git` entry: a file in a Git repository is not a candidate.

A file that a path of `[protections].excluded_paths` covers is a candidate, because the scope is each file below the root, personal files also (owner decision of 2026-11-30). Its member record has `excluded_path` true. No plan moves such a file, and a plan can keep it as the remaining copy ([INTERFACES.md](INTERFACES.md) section 4, "`--mode trash --duplicates`").

The detection has these stages:

1. `candidates`: the detection collects the candidates and puts them in groups by logical size. A size with one candidate is not examined again.
2. `samples`: the detection reads three samples of 16 KiB of each file (at the start, at the middle, and at the end) and calculates their SHA-256. A file of 48 KiB or less is read in full. Files with different sample digests are in different groups. A file that is not readable, or that changed after the walk measured it, is not examined again; the result counts it in `not_readable` or `changed`.
3. `content`: the detection reads each file of a group that has two files or more after stage 2 in full and calculates its SHA-256. It reads no other file in full.
4. `confirmation`: the detection compares the measurement of the open file before and after each read: the device, the inode, the link count, the logical size, the modification time, and the status change time. When one value of one file is different, or a file of a group is not readable, the group is not in the result; the result counts it in `groups_dropped`.

A group is two files or more with the same logical size and the same SHA-256 of their full content. The accounting of a group is:

- `logical_bytes`: the logical size of one file.
- Each member has its allocated bytes, its private allocated bytes as the scan reads them (the start of this section), and `clone_family` true when it is a member of an APFS clone family.
- `reclaim`: the bytes that a removal of each member except one returns, as the lower figure: the sum of the private allocated bytes of the members, minus the largest private allocated bytes of one member. The blocks of a clone are shared, so its private part is small or zero, and a group of clones has a reclaim of zero or near zero. `clones` is true when two members of the group have the same clone family. When the private bytes of one member are unavailable, the reclaim of the group is unavailable, with the cause; it is not zero.
- A move to the Trash returns no storage before the Trash is emptied ([ACTION_CONTRACTS.md](ACTION_CONTRACTS.md) section 7, `MoveToTrash`), so `reclaim` is the figure of a later removal from the Trash.

The bounds of a detection are: the minimum size; the bound of the names of the walk (the `max_entries` of a scan); the largest number of candidates (default 1,000,000); the longest duration (no bound by default); the largest number of groups in the result (default 10,000), with the groups above it counted in `groups_omitted`; and the largest number of members of one group (default 1,000), with the members above it, in the sequence of their paths, counted in `members_omitted` of the group. The detection reads the cancellation flag before each name of the walk and between the blocks of each read. The `completion` of a result is `complete`, `partial` (the walk has a region), `limit_reached` (the bound of the candidates or of the names), `deadline_reached`, or `cancelled`. A detection that is cancelled or that reaches its longest duration gives no group, because no group completed stage 4; at the bound of the candidates or of the names, the detection examines the candidates that it collected.

A result has a schema version (1, with no migration) and an identity. `svalnir duplicates find --save` stores it in the state directory ([INTERFACES.md](INTERFACES.md) section 4, "`duplicates`").

### Application inventory

Backlog task `APP-01` (Milestone 4; in code in `svalnir_agent::apps`, not validated on a host). The application inventory is a read-only list of the application bundles of the host and of the data that evidence connects to each one. It changes no file, records nothing, starts no process, and asks for no consent. It is an attribution for a person: it is not a policy input, and it never permits a removal. The inventory makes no plan.

**Folders.** The inventory reads three application folders: `/Applications` (folder `local`), `/System/Applications` (folder `system`), and `Applications` in the home directory of the account record (folder `user`). In each folder, each directory whose name has the extension `.app` (with the case of ASCII letters ignored) is a bundle. Each other directory of the folder is a subfolder, and the inventory reads its bundles in the same way, one level only. The inventory follows no symbolic link: a link in a folder is not a bundle and not a subfolder. A folder that does not exist has the outcome `absent`, and a folder that cannot be read has `not_readable`. The inventory reads at most 4,096 bundles; when there are more, the result is `truncated`.

**Bundle facts.** For each bundle, the inventory reads:

- **Information property list.** `Contents/Info.plist`, in the XML or the binary form, through `CFPropertyListCreateWithData`, at most 1 MiB. The values are `CFBundleIdentifier`, `CFBundleName` (else the bundle name with no `.app`), and `CFBundleShortVersionString`. A bundle with no `Info.plist`, with a file that cannot be read or parsed, with no identifier, or with an identifier that is not a valid name has the information `unknown` with a stated reason (`no_info_plist`, `info_plist_not_readable`, `no_bundle_identifier`, or `identifier_not_valid`) and no data entry. A valid identifier is 1 to 255 bytes of ASCII letters, digits, `.`, `-`, and `_`, and does not start with `.`. The same form applies to an application group.
- **Signature.** The code signature of the bundle on disk, through `SecStaticCodeCreateWithPath` and `SecCodeCopySigningInformation` with `kSecCSSigningInformation` and `kSecCSRequirementInformation`: the team identifier (`kSecCodeInfoTeamIdentifier`), the platform identifier (`kSecCodeInfoPlatformIdentifier`), and the application groups (`com.apple.security.application-groups` in `kSecCodeInfoEntitlementsDict`). The call reads what the signature declares; it does not validate the resources of the bundle. A bundle with no signature has no team identifier and no group. A failed call makes the signature `unavailable` with the status code, and the bundle then has no group evidence.
- **Apple application.** A bundle is an Apple application when it is in the folder `system`, when its signature has a platform identifier, or when its identifier starts with `com.apple.` (with the case of ASCII letters ignored). The inventory lists an Apple application, and no plan can make it a target.
- **App Store receipt.** Whether `Contents/_MASReceipt/receipt` exists, read with `lstat`.
- **Allocated size.** The allocated bytes and the logical bytes of the bundle, from a bounded scan of the bundle (`max_entries` 250,000, a time of 10 seconds, one worker) with the consent gate of this section. A partial scan gives a lower bound with the coverage `partial`. The scans of one inventory use at most 120 seconds together; after that time, each size that is not measured is unavailable with the cause `not_measured`. A size that is unavailable is never zero.

**Data entries.** For a bundle with a known, valid identifier `ID`, the inventory examines the fixed locations below in the Library of the home directory, with `lstat` of the name in its parent directory. Each name that exists is a data entry with its location, its evidence class, its object type, and its size, measured as the bundle is:

| Location | Path relative to the home directory | Evidence class |
| --- | --- | --- |
| `container` | `Library/Containers/ID` | `identifier_exact` |
| `group_container` | `Library/Group Containers/GROUP`, for each application group of the signature | `app_group` |
| `application_support` | `Library/Application Support/ID` | `identifier_exact` |
| `caches` | `Library/Caches/ID` | `identifier_exact` |
| `http_storage` | `Library/HTTPStorages/ID` and `Library/HTTPStorages/ID.binarycookies` | `identifier_exact` |
| `webkit` | `Library/WebKit/ID` | `identifier_exact` |
| `logs` | `Library/Logs/ID` | `identifier_exact` |
| `preferences` | `Library/Preferences/ID.plist` | `identifier_exact` |
| `saved_state` | `Library/Saved Application State/ID.savedState` | `identifier_exact` |
| `application_scripts` | `Library/Application Scripts/ID` | `identifier_exact` |
| `cookies` | `Library/Cookies/ID.binarycookies` | `identifier_exact` |
| `application_support`, `caches`, `logs` | `Library/Application Support/NAME`, `Library/Caches/NAME`, `Library/Logs/NAME`, where `NAME` is the bundle name | `name_only` |

- `identifier_exact`: the name is the exact bundle identifier. `app_group`: the name is an application group that the signature of the bundle declares. `name_only`: the name is the bundle name, with no identifier. A name match is never identifier evidence: a `name_only` entry is weak evidence, its row has that mark, and no selection takes it by default. A path that is an entry of a stronger class is not also a `name_only` entry. A bundle name that is not a valid single name (empty, `.`, `..`, or with `/`) gives no `name_only` entry.
- **Locations that macOS guards.** macOS guards the data of another application in `Library/Containers` and `Library/Group Containers`. Without Full Disk Access, the inventory reads the metadata of such an entry name in its parent and does not open the entry: its size is unavailable with the cause `consent_required`. An entry in a consent-gated area of the table above is treated in the same way.
- **Shared group containers.** A group container that the signatures of two or more bundles of the inventory declare has the list of those bundles. The inventory lists it for each of them.

The state of Full Disk Access comes from the probe of [section 13](#13-capabilities-and-source-support), as for a scan. A test gives the signature readings and the state of Full Disk Access to the inventory, with fixture bundles in a temporary directory.

### Data that removed applications left

Backlog task `APP-06` (Milestone 4). `svalnir apps orphans` is a read-only report of the Library entries of the home directory whose name has the form of a bundle identifier (the form of `application.cache-inventory`) that no application of the inventory claims, and that did not change in the quiet period of 30 days. It reads seven locations: `Library/Containers`, `Library/Group Containers`, `Library/Application Support`, `Library/Caches`, `Library/Logs`, `Library/HTTPStorages`, and `Library/WebKit`; without Full Disk Access the first two are not opened and have the outcome `consent_required`. An application claims a name when its identifier is the name or the name starts with the identifier and `.`, compared with the case of ASCII letters folded; an application group that a signature of the inventory declares claims a group container of that name. Apple names (`com.apple.`, `group.com.apple.`, a name that holds `.com.apple.`, and `systemgroup.`) are left out. The change time is the modification time of the entry itself, read with `lstat`; a symbolic link is not followed and is not listed. At most 16,384 children of one location are read and at most 1,024 entries are listed. Each entry has the path, the location, the name, the modification time, the allocated size of a bounded measurement, and the statement that the absence of an application is weak evidence: an application on another volume, a command-line tool, or a later installation can own the data. A name is also claimed when Launch Services knows an application for it or for a prefix of it with at least three components (`NSWorkspace.URLForApplicationWithBundleIdentifier`); such an entry counts in `launch_services_claimed`. `launch_services` is `read`, or `unavailable` when a query cannot be made, and then only the inventory claims names. The report has no removal mode: a person can select an entry for a manual Trash plan.

## 9. Host memory accounting

Expose `memory.physical_bytes` separately from VM-state observations. The adapter obtains the applicable runtime VM page size and retains it with all page-derived measurements. Do not assume 4 KiB or 16 KiB from the machine architecture, and do not reuse filesystem block size.

Candidate native backends include typed `sysctl` queries and supported Mach host-statistics flavors. Validate returned size/count, structure flavor, field availability, and platform revision before decoding. XNU identifies `hw.memsize` as physical-memory bytes and page-size queries as separate inputs; the native sysctl API requires typed buffers and checked lengths. [Sources][sysctl-definitions] [API][sysctl]

The following mappings describe meanings to preserve, not a claim that all fields exist on every supported release. [XNU's VM statistics definitions][vm-statistics] distinguish them:

| Host-scoped metric | Interpretation |
| --- | --- |
| `memory.vm.{free,active,inactive,wired}_pages` | Native VM-state gauges, converted with the applicable page size |
| `memory.vm.speculative_pages` | A subset already included in `free_count`; do not add it again |
| `memory.vm.{internal,external}_pages` | Anonymous and file-backed gauges; not additional disjoint slices |
| `memory.compressor.physical_pages` | `compressor_page_count`: pages physically occupied by compressed data |
| `memory.compressor.uncompressed_pages` | `total_uncompressed_pages_in_compressor`: logical page content represented |
| `memory.compressor.{compressions,decompressions}_total` | Cumulative page-operation counters |
| `memory.vm.{pageins,pageouts}_total` | Native paging counters, distinct from compressor swap counters |
| `memory.swap.{swapins,swapouts}_total` | Explicit native swap counters where supported |

Braces in tables abbreviate separate registered metric names, not literal wire IDs. VM gauges use `page`; these cumulative counters use `page` with `kind: counter`. Optional derived byte metrics retain their input IDs and page-size evidence. All host measurements describe the host's recorded boot identity.

Multiplying a page count by runtime page size produces a byte representation of that particular count. “Logical uncompressed bytes represented” and “physical compressor bytes” must keep their distinct names. Their difference is not a general amount of memory Svalnir can reclaim.

Do not create a universal “RAM used” equation by summing every VM category. Categories can overlap, and readings taken through different calls can differ in time. Any derived summary must publish its exact definition, exclusions, and source compatibility. The initial policy needs trustworthy pressure and attributed footprint; it does not require a misleading pie chart that sums to physical RAM.

## 10. Native memory pressure

The host-scoped `memory.pressure` metric has `kind: state`, `unit: state`, and available values `normal`, `warning`, and `critical`. Unavailable pressure uses `value: null` and a reason. A high RAM utilization ratio, nonzero swap, or an unrecognized native flag cannot be mapped to critical pressure.

[Dispatch memory-pressure sources][pressure] provide native pressure events. Their event timestamp, subscription lifecycle, and last known state must remain distinct from a fresh synchronous measurement.

A backend exposing maintained pressure state must validate how it initializes current state, establishes continuity, handles delayed/coalesced events, and recovers after gaps or wake. Repeating an old event every collection tick does not manufacture independent measurements. Each sample records whether its provenance is a poll, event, maintained state, or derivation in the associated adapter metadata.

The policy's required distinct observations and freshness rules still apply. A maintained-state backend must establish a reviewed evidence contract that satisfies them, including fresh corroborating observations where required. Otherwise pressure-dependent admission remains unavailable. Startup, collector failure, and wake must not default to normal. This is a backend release gate; the existence of an event API alone does not satisfy the first-release monitoring requirement.

## 11. Process and application memory

Keep these quantities separate for each process generation:

| Process-scoped byte gauge | Meaning and restriction |
| --- | --- |
| `process.resident_bytes` / RSS | Resident address-space accounting; includes mappings that do not equal exclusive physical ownership |
| `process.footprint_bytes` | Native charged-footprint measure used by the configured application budget |
| `process.virtual_bytes` | Virtual address-space size; not committed RAM |
| `process.peak_footprint_bytes` | A peak over the source's stated lifetime/window; not current footprint |

Separately registered process paging counters describe source-defined activity, not exact process swap occupancy.

Apple's footprint guidance explains that clean resident pages and dirty/compressed memory have different accounting treatment. It demonstrates `proc_pid_rusage` and `ri_phys_footprint`; its self-process example does not guarantee access to arbitrary other processes. Do not substitute RSS when footprint is unavailable, or add RSS, footprint, and swapped content into a new total. [Source][footprint]

A process adapter may use supported `proc_pidinfo`/`proc_pid_rusage` flavors where available. Returned structure size, target liveness, process generation, permission failures, and native revisions must be checked. XNU's process declarations expose process start and memory fields, but declarations alone do not prove runtime visibility. [Source][proc-info]

The application-scoped `application.attributed_footprint_bytes` gauge is the checked sum of the selected native footprint measure over a verified membership snapshot. Record the member list, membership revision, per-member sample IDs, maximum skew, and attribution method. Label it “sum of attributed process footprints.” It is neither exact exclusive physical allocation nor predicted RAM recovery. For the memory guard, the membership snapshot has the registered process and its bundle helpers only ([ACTION_CONTRACTS.md](ACTION_CONTRACTS.md) section 8), so the footprint of a process that the application started from outside its bundle is not in the sum of the guard.

Membership requires positive application/job evidence. An association records its attribution method; the initial spellings are `launch_services`, `responsible_process`, and `launchd_job`. Executable evidence can include the signing identifier and the team identifier of a validated code signature. Parentage, display name, executable basename, or shared signing identity alone does not establish exclusive ownership. Shared services remain separately identified unless a tested adapter supplies defensible attribution.

An exited member is not simply a zero reading. Verify its exit and update the membership snapshot; an inaccessible member remains missing. Partial coverage cannot silently satisfy or clear a complete-application budget predicate. A membership change invalidates the corresponding qualifying window while preserving incident usage and cooldown history.

Foreground state, owner, protected status, and application liveness are independent evidence. Unknown foreground identity is not background. The list of running applications and the active state of each entry are current only when the main run loop of the collecting process ran after the previous read. A collector with no such evidence reports each foreground state as unknown and marks the snapshot as possibly stale. Ordinary collection avoids raw arguments, environment variables, file contents, and unnecessary cross-user inventory.

Owner decision of 2026-11-20 (Milestone 4): the listening TCP ports and the working directory of a process of the user, as optional context in the detail of one process. Each value has the observation envelope of section 4, and a query that fails is unavailable, not empty. The values are evidence for a person before a stop. They are not policy inputs, and they do not establish membership in an application group. A working directory is a path of the user and follows the privacy rules for paths in logs and exports.

The build has this context in the process adapter of the agent library (`ProcessCollector::collect_context`) and in `processes show` ([INTERFACES.md](INTERFACES.md) section 4); it is not validated on a host. It registers two metrics and, in addition to the units of section 4, the units `path` and `endpoint`, to which no arithmetic applies:

| Metric | Unit and value | Native source |
| --- | --- | --- |
| `process.working_directory` | `path`: one path in the encoding of [INTERFACES.md](INTERFACES.md) section 3 | `proc_pidinfo(PROC_PIDVNODEPATHINFO)`, field `pvi_cdir.vip_path` |
| `process.listening_tcp_ports` | `endpoint`: a sorted set of the local endpoints of the TCP sockets in the listening state, each with the address family, the bind address, the port, and a mark for a wildcard bind (`0.0.0.0` or `::`), and a `truncated` mark | `proc_pidinfo(PROC_PIDLISTFDS)`, then `proc_pidfdinfo(PROC_PIDFDSOCKETINFO)` for each socket descriptor |

The collector reads the two values only on request, for one process generation of the effective user; the inventory, `processes top`, and the periodic sampling of the agent do not read them. A process of another user is `permission_denied` with no query. The collector reads the identity evidence of the PID before and after the queries; when it is not that of the requested generation, each value is `identity_changed`, or `resource_gone` for a process that exited, so a reused PID never gives the data of another process. The collector examines at most 4096 file descriptors and reports at most 64 ports; when a ceiling is reached, the set is marked `truncated` and the observation has the coverage `partial`. It reads no remote address and reports no connected socket. The structure sizes and field offsets come from `<sys/proc_info.h>` of the macOS SDK, and the adapter checks the size that each call returns. No policy, grouping, or controller code reads the values, and the agent writes them to no log and no store.

Owner decision of 2026-11-30 (`GUI-09`): the full command line of one process generation on request. A person asks for it with `processes show --command-line` ([INTERFACES.md](INTERFACES.md) section 4) or with the control of the process detail of the window. The build has it in the process adapter of the agent library (`ProcessCollector::collect_command_line`), and it is not validated on a host. The collector reads the arguments of the argument area (`KERN_PROCARGS2`, at most 1 MiB, the `kern.argmax` value of macOS 27) of that one generation at the time of the request, and reads no environment string. A process of another user is `permission_denied` with no query. The collector reads the identity evidence of the PID before and after the query; when it is not that of the requested generation, the value is `identity_changed`, or `resource_gone` for a process that exited, so a reused PID never gives the arguments of another process. The buffer is one byte larger than the bound, so a complete area is never cut. An argument area that is longer than the bound is not read, and the value is `inconsistent`: for a buffer smaller than the area, the kernel gives the end of the area, which has environment strings, not its start. The value is shown only: Svalnir does not store it, write it to a log, the journal, or a diagnostics export, or use it as a policy input, and the MCP server does not return it. The inventory, `processes top`, `processes sessions`, and the periodic sampling of the agent do not read it.

### Coding-agent sessions

Owner decision of 2026-11-30 (Milestone 4): the attribution of processes to a session of a coding agent is an evidence source of a process generation. The build has the reading of the session marker of one process generation in the process adapter of the agent library (`ProcessCollector::collect_session_markers`, `read_session_markers`), the attribution (see the end of this part), and the manual stop of leftovers (`processes stop --session` and `--closed-sessions`, [INTERFACES.md](INTERFACES.md) section 4); none is validated on a host. The build also has the session record source of Claude Code (see "Session record" below), which is not validated on a host. The transcript reading and the idle-session preference of the memory guard are planned.

A coding agent is a program that starts processes for a developer, for example a development server, a file watcher, or a test runner. A session is one run of that program: one agent process generation. A process that a session started can continue to run after the session ends.

The attribution uses three evidence sources. Each one is read on request, for one process generation of the effective user, and each reading has the observation envelope of section 4:

| Evidence | Source | Rule |
| --- | --- | --- |
| Session marker | An environment variable that the coding agent gives to each process that it starts. The collector reads the environment strings of the process after its arguments (`KERN_PROCARGS2`) | The collector compares each string with the marker names of the agent table only. It keeps, returns, and logs no other string and no value. A process that refuses the query, and a buffer that is cut, give `unknown`, not "no marker" |
| Agent ancestor | The parent chain of the process, where each member is a process ID together with its start time | The chain ends at a live agent process generation, or it does not. A parent that exited, and a process ID that another process uses now, end the chain |
| Session record | The record that the coding agent keeps for its session in its configuration folder | The record is evidence only when its process ID and start time are those of a live agent process generation. The collector reads it with a size bound and follows no link. An unknown form gives "unavailable" |

The agent table is in the code (`svalnir_core::session::AGENT_TABLE`). It has one entry for each supported coding agent: the kind of the agent, its marker names, the marker names that carry a session identifier, and, when a source is added, the location and the form of its session record. Each name comes from the documentation of that agent, and the table has more than one agent from the start. The table has these entries, from the documentation that was read on 2026-11-30:

| Kind | Marker names | Session identifier | Source |
| --- | --- | --- | --- |
| `claude_code` | `CLAUDE_CODE_CHILD_SESSION`, `CLAUDE_CODE_SESSION_ID` | `CLAUDE_CODE_SESSION_ID` | [Claude Code environment variables][claude-code-env] |
| `gemini_cli` | `GEMINI_CLI` | None | [Gemini CLI shell tool][gemini-cli-shell] |

The session record source is one more column of the table: the folder of the records below the home directory and the form of a record. Only `claude_code` has one (see "Session record"); `gemini_cli` has no record source, so no record is read for it.

Claude Code also sets `CLAUDECODE`, but its documentation says that IDE extensions set that variable in their integrated terminals too, so it is not a marker. The documentation of the Codex CLI, of the Copilot CLI, and of other agents that were read gives no variable that the agent sets in the processes that it starts, and Cursor documents `CURSOR_AGENT` only for the terminal of its editor and `CURSOR_SANDBOX` only for sandboxed commands, so the table has no entry for them.

The marker reading compares the name of each environment string (the bytes before the first `=`) with the marker names, and gives for each agent kind with a marker whether a name of a session identifier was present. It never gives the identifier. The collector reads the argument area with a buffer of `kern.argmax` bytes, checks the identity evidence of the process generation before and after the query, and gives `permission_denied` with no query for a process of another user. The observation has the metric `process.session_marker` and the unit `state`.

#### Session record

Owner decision of 2026-11-30 (`SES-05`): the record that a coding agent keeps for its session is evidence of an open session: the session ID, the working directory, and the status. The build reads it in the agent library (`platform::process::read_session_record` and `session_records`, with the parser `svalnir_core::session::parse_record`); it is not validated on a host. These rules apply:

- **Source.** Claude Code keeps one file `PID.json` for each agent process generation in the folder `.claude/sessions` of the home directory. The documentation of Claude Code does not describe this file, so its form (`claude_code_v1`) is the form that was seen on 2026-12-02: a JSON object with `pid`, `procStart` (the start time of the process in UTC, in the form `Tue Dec  1 16:33:19 2026`), `sessionId`, `cwd`, and the optional `status` and `statusUpdatedAt` (milliseconds since the Unix epoch). A configuration folder that `CLAUDE_CONFIG_DIR` moves is not read: the session marker gives no value, so the folder of a session is not known, and the record of that session is `absent`.
- **Read.** The source reads the file only for the agent process generation of an open session, on request. It opens each name of the folder below the home directory of the account record with no link followed, needs a regular file of the effective user, and reads at most 64 KiB. A link, another file type, a file of another user, and a larger file are `unavailable` with their reason.
- **Identity.** A record is evidence only when its `pid` is the process ID of the agent process generation and its `procStart` is the start time of that generation, to the second. A record of another generation, for example of an earlier process with the same process ID, is `unavailable` with the reason `stale`.
- **Form.** The file belongs to another tool and can change. Each other form, for example a missing field, a field of another type, a session ID that is not 1 to 128 letters, digits, `-`, or `_`, a working directory that is not absolute, or a status text with other characters, is `unavailable` with the reason `malformed`.
- **Fields.** The parser keeps four values: the session ID, the working directory, the status (`busy`, `idle`, another text of at most 64 characters, or absent), and the time of the status. It keeps no other field of the file, for example no title. The project name of a session is the last component of its working directory.
- **Reading.** The reading of one agent process generation is `present` with the record, `absent` (no file), `unavailable` with a reason (`stale`, `malformed`, `too_large`, `not_regular_file`, `other_owner`, `read_failed`, or `home_unknown`), or `no_source` for a kind with no record source.
- **Use.** The record is evidence for a person: the clients show the project name, the working directory, and the status of an open session. In this build the record does not change the attribution, because the marker reading never gives the session identifier of a process (see "Leftover" below). The working directory follows the privacy rules for paths, and Svalnir writes the record to no log, no journal record, and no store.

A session has one of three states:

| State | Meaning |
| --- | --- |
| `open` | The agent process generation of the session is alive |
| `closed` | A reading established that the agent process generation of the session exited |
| `unknown` | A reading that the state needs is `unknown` or unavailable |

A process with the session marker has one of three attributions:

| Attribution | Meaning |
| --- | --- |
| `attached` | Its parent chain reaches a live agent process generation: it is a process of that open session |
| `detached` | Its parent chain reaches no live agent process generation, and the two facts are known |
| `unknown` | A fact is `unknown` |

A detached process is not always a process of a closed session. A coding agent can start a process through a shell that exits, and that process is then detached while its session is open. A leftover is thus a detached process generation of the user for which one of these conditions is also true and known:

- The marker carries a session identifier, and the session of that identifier is `closed`: no live agent process generation has a session record with that identifier.
- The marker carries no session identifier, and no agent process generation of that agent kind is alive for the user.

In each other case the process is detached with a session that is not known, and it is not a leftover. An unknown fact never makes a leftover. Without a session identifier, the leftovers of one agent kind are one set.

These rules apply:

- **Identity.** A process ID with no start time attributes nothing. A name, a path, or a command line never makes a process a member of a session.
- **Not a membership.** The session attribution is not the membership of an application instance, and it does not change `application.attributed_footprint_bytes`. A sum over the processes of a session has the label "sum of attributed process footprints" and is not a prediction of the memory that a stop returns.
- **Use.** The attribution is evidence for a person before a manual stop. It is an input of a decision in exactly two places: the candidate order of the memory guard for an idle session ([POLICY_SPEC.md](POLICY_SPEC.md) section 10), and the limit of one rule of the catalog of hard protections for a manual stop ([ACTION_CONTRACTS.md](ACTION_CONTRACTS.md) section 8). It never selects a target alone, and no timer ends a session.
- **Stop.** The plan of a manual stop of a leftover seals the session facts of each process target, which is a change of the plan schema. The stop reads the marker, the parent chain, and the condition of the leftover again immediately before each signal, with the identity evidence of the process generation. One rule of the catalog of hard protections has a limit for such a stop ([ACTION_CONTRACTS.md](ACTION_CONTRACTS.md) section 8). A leftover that macOS attributes to an application, for example through the responsible process to the terminal application that ran the coding agent, has an application association: the stop shows it with the reason "attributed to application NAME" and its PID, and does not stop it, because such a process is a target only through its application instance (owner decision of 2026-12-01). The stop also names each leftover that the inventory does not have. The build has these two rules in `processes sessions` and in the question of `processes stop`; they are not validated on a host.
- **Transcripts.** The session source can open and read the content of the transcript of a session, for example to show the title of the session. This is different from the project activity source of [CLEANUP_RULES.md](CLEANUP_RULES.md) section 6, which reads names and metadata only. The content of a transcript is personal data: the client shows it on the host only, and Svalnir writes it to no log, no journal record, no store, and no diagnostics export, and does not return it through the MCP server.
- **Collection.** The inventory, `processes top`, and the periodic sampling of the agent do not read the three sources. The exception is an enabled idle-session table of the memory guard, for which the agent reads them for the candidates of a memory incident only.

The build has the attribution as a pure function of the core (`svalnir_core::session::attribute_sessions`) on one snapshot of the processes of the user (`session_snapshot` of the process adapter): for each process, the parent process ID, the start time, the executable path, and the marker reading. It is not validated on a host. These are the rules of the function where the text above leaves a choice:

- **Agent process generation.** A process is an agent process generation of a kind when a component of its executable path has a documented command name of the kind (`claude` for `claude_code`, `gemini` for `gemini_cli`), or when it has no marker of the kind and a live process with the marker of the kind is its child: it gave the marker. A process whose executable file name is an interpreter of a documented install of the kind (`node` for the two kinds) and that has no marker of the kind, and a process with no executable evidence, can be an agent process generation that nothing shows: the liveness of the kind is then `unknown`. These rules can only add an agent, so a path can remove a leftover but never make one.
- **Parent chain.** The chain follows the parents that have the marker of the kind. The first parent with no marker of the kind, or with a command name in its path, is the agent: the process is `attached`. A parent that is not a process of the user and a parent that started after its child (a process ID that another process uses now) end the chain: the process is `detached`. `launchd` (process ID 1) ends the chain too, and the process is `detached` only when the environment of the launchd user domain is known to have no marker name of the kind: `launchd` gives that environment to each process that it starts, so a marker name there marks processes that no coding agent started. When that environment has a marker name of the kind, or its reading is not known, a chain of the kind that ends at `launchd` is `unknown`, and the process is never a leftover (owner decision of 2026-12-01). The reading is in the snapshot (`launchd_markers`): macOS has no public function for that environment, so the process adapter runs the documented subcommand `launchctl getenv NAME` of the root-owned `/bin/launchctl` for each marker name of the agent table, after the ownership checks of the root-owned tools of the rules, with an empty environment, no standard input, and one deadline of 2 s for all the queries of the read. `launchctl getenv` reads the domain of the caller: the `gui` domain of the user for the agent, and the domain of the login of a command, for example the `user` domain of an SSH login, which can differ. It keeps at most one byte of each output, only to know whether the variable is set, and keeps no value; a query that fails is not known. The `print` subcommand also shows that environment, but its documentation says that its output is not an interface. This reading is not validated on a host. A parent with no start time or with an unknown marker reading, a parent that is not in a snapshot that is not complete, and a chain longer than 64 give `unknown`.
- **Leftover.** The marker reading never gives the session identifier of a process, so a session record cannot close the session of one identifier, and the state of that session is known only when no agent process generation of the kind is alive: each session of the kind is then `closed`. A detached process is thus a leftover when, for each kind of its markers, no agent process generation of the kind is alive and each process of the user was classified. With a live agent of the kind, a detached process is not a leftover, also when its marker carries a session identifier.
- **Session identity.** An open session is its agent process generation, `ses-KIND-PID-START`. This build reads no session identifier of a process, so the leftovers of one kind are one closed set, `ses-KIND-closed`, and the other processes of the kind that are not attached are one set of the state `unknown`, `ses-KIND-unknown`. A process with markers of two kinds is in a set of each kind.

A consequence: on a host where a process of an interpreter of a documented install (`node`) runs with no marker, the liveness of each kind with that interpreter is `unknown`, and no process of the kind is a leftover.

## 12. Swap and optional CPU context

Swap occupancy, allocation, and activity are different metrics. A supported typed `vm.swapusage` adapter may expose host-scoped `memory.swap.{allocated,used,available}_bytes` gauges after its SDK layout, returned size, units, and semantics are verified. This document does not prescribe an unverified structure layout or claim availability on every macOS release.

Explicit VM `swapins`/`swapouts` counters can provide page rates and page-equivalent byte rates using the matched runtime page size. They do not measure exact SSD write traffic: compression, metadata, and other I/O are outside that conversion. Ordinary page-ins/page-outs include different activity and must not be relabeled as swap traffic. [Source][vm-statistics]

Do not derive exact per-application swap occupancy by distributing host swap in proportion to RSS or footprint. Swap use may remain after an intervention; recovery is defined by the authorized pressure or application predicate, not by forcing swap to zero. Swap files remain outside cleanup.

Optional process CPU context uses `process.cpu_time_ns`, a verified cumulative counter normalized to nanoseconds, and derives `process.cpu_core_equivalent_percent` as a finite rate with unit `percent`:

```text
core_equivalent_percent = 100 * delta_process_cpu_ns / elapsed_ns
```

This measure can exceed 100% when work uses multiple cores. If a normalized fraction of host CPU capacity is also shown, document the denominator, processor availability changes, and sampling interval. A logical-core count is a utilization convention, not a claim that heterogeneous cores provide equal throughput. CPU-time unit conversion must be verified for the particular native field; a generic “time” field name is insufficient.

CPU, load average, footprint growth, and swap activity may explain contention. They do not add CPU-only termination authority to the existing policy.

## 13. Capabilities and source support

A metric support record binds its definition to adapter revision, native API/flavor, tested OS build and architecture, worker role/signing context, required permissions, known limits, and validation evidence. Candidate implementations and XNU `main` declarations are not a release support matrix.

Capability states are `available`, `denied`, `unsupported`, or `unknown`, independently of an individual observation's availability. Probe the intended operation and resource under the actual worker. Agent access cannot be inferred from Terminal, GUI, or root access, and a read probe does not authorize deletion or signaling.

Apple does not provide a supported universal Full Disk Access confirmation API. An actual-resource failure must remain actionable diagnostic information; reading TCC databases or an unrelated successful probe cannot establish universal access. [Source][fda]

Use bounded probes and invalidate results on relevant worker, permission, mount, or lifecycle changes. Capabilities can disappear after a successful probe, so executors still handle actual-operation denial. Optional metrics can degrade independently; a missing required metric blocks its predicate without disabling unrelated observation.

## 14. Action effects and measured recovery

Each intervention relates its existing `OperationId` and `StepId` to before/after observation IDs. Preserve acquisition intervals, source definitions, target identities, coverage, and any observation gap.

A comparable capacity change is:

```text
observed_available_delta_bytes = after_available_bytes - before_available_bytes
```

Report a signed value only when both measurements describe the same selected-volume metric and compatible identity. Changed mounts, missing samples, or incompatible sources make the delta unavailable. Never subtract an important-usage estimate from a statfs baseline.

The action contract independently reports dispatch, verified removal or exit, attribution, durability, and aggregate completion. Examples illustrate why those dimensions remain separate:

| Evidence | Permitted report |
| --- | --- |
| Entry removed; available capacity unchanged | Verified removal and measured zero capacity change |
| Entry removed; capacity falls | Verified removal and negative observed delta |
| Original application exits; critical pressure persists | Verified exit; global recovery not established |
| RSS falls; footprint is unchanged | RSS reduction; no attributed footprint reduction |
| Action accepted; after-sample denied | Submitted action; resource effect unavailable |

There is no universal `memory_reclaimed_bytes` formula. Disappearing process RSS, footprint differences, compressor changes, and host free-page changes answer different questions. Preserve those measurements rather than selecting whichever gives the largest benefit.

Concurrent applications and kernel activity can improve or consume capacity during observation. Report “observed change after operation” unless a separately validated experiment establishes causal attribution. An aggregate `Completed` result does not imply successful incident recovery; an unavailable after-sample is not measured no-effect.

## 15. Acceptance requirements

[VALIDATION.md](VALIDATION.md) owns executable validation plans and release evidence. The resource model requires these invariants:

- Exact integer round trips preserve values beyond JavaScript's safe-integer range; unavailable and zero remain distinguishable.
- Unit and source tests distinguish filesystem blocks, 512-byte allocation units, VM pages, bytes, and native time units.
- Hard links, clones, sparse files, snapshots, inaccessible regions, and mount changes cannot produce unsupported exclusive-reclaim claims.
- Replayed samples, counter resets, excessive skew, collector restart, and wake cannot advance qualification or manufacture recovery.
- Partial application membership, PID reuse, process relaunch, and denied footprint cannot become a complete zero-valued application observation.
- Pressure events retain acquisition and continuity semantics; missing current-state evidence cannot be labeled normal.
- Required evidence is probed under the actual worker and retained through transport without silently broadening scope.
- Completed actions with zero, negative, or unknown improvement preserve the action outcome and resource result independently.

Validate portable arithmetic and policy with injected observations and clocks. Validate native meanings, permissions, event continuity, and identities on the declared macOS matrix using disposable fixtures.

## Primary references

Archived man pages establish field semantics; implementation must use the selected SDK's actual declarations and verified runtime behavior.

- [Apple: statfs filesystem statistics][statfs]
- [Apple: stat file metadata][stat]
- [Apple: Checking volume storage capacity][capacity]
- [Apple: APFS volumes, shared space, reserves, and quotas][apfs]
- [Apple: APFS clone, shared-capacity, and sparse-file accounting][apfs-accounting]
- [Apple: unlink semantics][unlink]
- [Apple: FSEvents event handling and reconciliation][fsevents]
- [Apple/XNU: VM statistics declarations][vm-statistics]
- [Apple/XNU: process information declarations][proc-info]
- [Apple/XNU: sysctl memory and page-size declarations][sysctl-definitions]
- [Apple: sysctl API][sysctl]
- [Apple: Dispatch memory-pressure source][pressure]
- [Apple WWDC22: Profile and optimize your app's memory][footprint]
- [Apple Developer Technical Support: Full Disk Access checking][fda]
- [Claude Code: environment variables][claude-code-env]
- [Gemini CLI: shell tool][gemini-cli-shell]

[statfs]: https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/statfs.2.html
[stat]: https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/stat.2.html
[capacity]: https://developer.apple.com/documentation/foundation/checking-volume-storage-capacity
[apfs]: https://support.apple.com/en-ie/guide/disk-utility/dskua9e6a110/mac
[apfs-accounting]: https://developer.apple.com/documentation/foundation/about-apple-file-system
[unlink]: https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/unlink.2.html
[fsevents]: https://developer.apple.com/library/archive/documentation/Darwin/Conceptual/FSEvents_ProgGuide/UsingtheFSEventsFramework/UsingtheFSEventsFramework.html
[vm-statistics]: https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/vm_statistics.h
[proc-info]: https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/proc_info.h
[sysctl-definitions]: https://github.com/apple-oss-distributions/xnu/blob/main/libkern/libkern/sysctl.h
[sysctl]: https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man3/sysctl.3.html
[pressure]: https://developer.apple.com/documentation/dispatch/dispatch_source_type_memorypressure
[footprint]: https://developer.apple.com/videos/play/wwdc2022/10106/
[fda]: https://developer.apple.com/forums/thread/835851
[claude-code-env]: https://code.claude.com/docs/en/env-vars
[gemini-cli-shell]: https://github.com/google-gemini/gemini-cli/blob/main/docs/tools/shell.md
