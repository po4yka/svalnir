# Svalnir Cleanup Rules

**Status:** Design specification. The registry below contains proposed integrations, not implemented adapters or verified claims that a directory is safe to delete. The `rule` module of `svalnir-core` has the declaration types, the registry interface, and the eligibility evidence of sections 2 to 9. The `rules` module of `svalnir-agent` has the registry, the discovery of `svalnir.expired-temporary` and of `xcode.inactive-derived-data`, the discovery for an eviction (root resolution, process evidence, overlap resolution, and the facts of admission), the discovery of `project.dependency-directory` for a manual eviction, and the inspection of the rules of section 10 that have an inspection, and the rules with an owner operation of section 9. Each layout of each rule is `proposed`: no rule has a validation record, so no build evicts data under a rule.

**Last reviewed:** 2026-11-22

This document defines which filesystem data Svalnir may classify as disposable, the evidence required to select it, and the contract each cleanup adapter must satisfy. [POLICY_SPEC.md](POLICY_SPEC.md) controls when authorized cleanup is admitted. [ACTION_CONTRACTS.md](ACTION_CONTRACTS.md) controls dispatch, cancellation, journaling, and outcomes. The component and security boundaries remain those in [ARCHITECTURE.md](ARCHITECTURE.md) and [THREAT_MODEL.md](THREAT_MODEL.md). [RESOURCE_MODEL.md](RESOURCE_MODEL.md) defines the size and capacity measurements, and [VALIDATION.md](VALIDATION.md) owns the release evidence for rule promotion (`VAL-05`).

Automatic eviction of approved regenerable data is a first-release requirement. The current absence of implemented adapters must remain visible. Implementation must graduate a useful reviewed rule set through the gates below; treating every integration as permanently observation-only would not satisfy the product.

## 1. What a rule authorizes

A rule is a versioned, reviewed classifier and execution adapter for a specific data lifecycle. It is not a list of path globs.

The rule answers:

- Which producer owns this data, and which layouts are understood?
- Why can this particular item be recreated or discarded?
- Which identities, activity conditions, and namespace constraints must hold?
- Which action modes and execution principal are supported?
- What are the bounds, rebuild consequences, and observable outcomes?
- When must the adapter skip an item or stop a batch?

A valid rule does not itself grant permission to act. Execution also requires an applicable `PolicyRevision`, `ActionGrant`, current OS access, and, where relevant, a helper-enforced `PrivilegeGrant`. Selecting an ID in `approved_rules` cannot bypass any of these checks.

Inspection, manual Trash, manual rule-based permanent eviction, and automatic permanent eviction are separate modes, with the serialized names `inspection`, `manual_trash`, `manual_eviction`, and `automatic_eviction`. A rule may support inspection only or any validated subset of the action modes. Approval for one mode must not imply approval for another.

## 2. Identity, versions, and lifecycle

A rule reference is an immutable pair of rule ID and implementation revision. Plans and authorizations bind the reviewed revision; display names and mutable aliases are not execution identities.

IDs use a stable producer/category namespace, such as `svalnir.expired-temporary`. A revision changes when eligibility, scope, supported layouts, exclusions, execution methods, or consequences change. A new revision is not silently substituted into an existing plan.

| Lifecycle state | Permitted behavior |
| --- | --- |
| Proposed | Documentation and fixture design; no production execution |
| Inspection validated | Bounded discovery and qualified estimates for the tested layouts |
| Manual action validated | Explicitly selected, bounded actions after applicable execution gates |
| Automatic eviction validated | Unattended permanent eviction under standing grants and policy |
| Disabled | No new dispatch; inspect only if the reason for disabling still permits it |
| Retired | Existing history remains interpretable; new plans are rejected |

Promotion requires recorded evidence, not merely changing a registry flag. An implementation can support different lifecycle states for different owner versions or layouts. The sealed plan binds the layout that the rule found for each of its targets ([ACTION_CONTRACTS.md](ACTION_CONTRACTS.md) section 3), and the lifecycle state that permits a step is the state of that layout. A target of a `proposed` layout is thus not removed under a validated layout of the same rule revision.

The serialized lifecycle states are `proposed`, `inspection_validated`, `manual_action_validated`, `automatic_eviction_validated`, `disabled`, and `retired`. A declaration gives one state for each supported layout. Each validated state has a reference to its validation record under [VALIDATION.md](VALIDATION.md); a validated state with no reference is not a valid declaration. A `disabled` state says whether inspection stays permitted. A state that the reader does not recognize permits no mode.

The lifecycle state of a layout is a constant of the rule declaration in the source code (`crates/svalnir-agent/src/rules/`). A promotion is a reviewed change of that constant, together with its validation record ([VALIDATION.md](VALIDATION.md) section 13), in a new build. No command, configuration key, environment variable, or record of the state directory changes a lifecycle state, and a released build has no function that does. Only a test build (a unit test, or a debug build with the Cargo feature `test-support`) can make a registry with a different state for a fixture test; its reference text starts with `test-fixture/` and names no validation record.

The stages of a promotion are in sequence, and each one needs its record: `inspection_validated`, then `manual_action_validated`, then `automatic_eviction_validated`. One record can cover more than one stage when it has the cases of each stage.

Changes that broaden roots, ownership, action modes, or consequences require corresponding grant review. An existing plan executes only its exact original revision while that revision remains registered, supported, and authorized; even a narrower replacement requires a new plan. A safety fix may revoke the old revision and inhibit its pending work. Unknown IDs, revisions, or layouts cannot fall back to a generic cleaner.

Rules ship with reviewed application code in the initial release. User configuration supplies allowed parameters and exclusions; it does not supply shell commands, executable plugins, or arbitrary deletion programs.

## 3. Rule declaration

The following is the logical declaration contract.

| Field | Required content |
| --- | --- |
| `id`, `revision` | Stable identity and immutable behavior revision |
| `owner` | Producer/application identity and attribution method |
| `support_matrix` | Tested macOS, producer, layout, and filesystem conditions |
| `lifecycle_state` | Validated modes for each supported combination |
| `root_resolver` | Approved root discovery and identity verification |
| `candidate_unit` | The smallest indivisible selectable object or fixed object set |
| `regenerability` | Evidence, prerequisites, exceptions, and expected rebuild impact |
| `retention` | Age basis, minimum retention, timestamp uncertainty treatment |
| `activity_protocol` | Producer activity evidence, quiescence requirements, and expiry |
| `namespace_protocol` | Traversal, ownership, replacement-race assumptions, and confinement evidence |
| `exclusions` | Additional protected descendants and unsupported object types |
| `modes` | Inspection, supported manual actions, and automatic eviction capability |
| `executor` | Owning-user adapter or narrowly supported privileged adapter |
| `work_charge` | Basis for `work_bytes`, entry counts, and execution bounds |
| `failure_policy` | Skip/stop conditions and which evidence may be refreshed |
| `verification` | Observable effects and remaining uncertainty |
| `provenance` | Primary documentation, relevant source revisions, and review evidence |

The declaration type of `svalnir-core` has these parts of the contract: `id` and `revision`, `owner`, the supported layouts with their lifecycle states and their hard-link policies (section 6, "Hard links in a unit"), the approved roots, `retention`, the checks and the windows of `activity_protocol`, `exclusions`, `modes`, the deletion method, `executor`, the rebuild cost, and the candidate and pass ceilings and the measurement expiry of `work_charge`. An approved root is relative to the home directory of the user, to the state directory of Svalnir, to the location that the configuration of the producer names, or, for the base `user_selected`, to a project directory that a discovery finds below a directory that the user names for the rule (section 12, `project.dependency-directory`); it is never an absolute path from user input. A root of the base `user_selected` has no default location, and the discovery for an eviction gives it no path. A root of the base `producer_installation` is below the documented absolute prefix of an installation of the producer, such as `/opt/homebrew` (section 12, `homebrew.cleanup`), or below a system location of the producer; the discovery for an eviction gives it no path either. `candidate_unit`, `regenerability`, `namespace_protocol`, `failure_policy`, `verification`, and `provenance` have no field in that type yet. A rule that needs one of them for a validated mode adds the field with its implementation. The `executor` part of a rule with the deletion method `producer_operation` is an owner-operation declaration, a separate type beside the rule declaration (section 9).

A missing support range, age policy, concurrency argument, or work bound is an incomplete rule. A declaration with no layout, no root, no activity check, a zero minimum age, a work ceiling with a zero part, a zero measurement expiry, or an unknown rebuild cost is rejected. So is a root path that is absolute or that has an empty, `.`, or `..` component, a layout that is validated for a manual action or for automatic eviction when the implementation has no such mode, a hard-link policy that the build does not recognize, and a layout with the `confined` hard-link policy in a rule that does not remove its units with `bounded_unlink` or that does not support regular files. Each implementation has the inspection mode. No universal minimum age or cache-retention default is established here; each released revision must supply concrete validated values.

Rule parameters may tighten approved scope. A parameter that expands it must be constrained by the rule and the corresponding grants. The most restrictive applicable exclusion, grant, and resource limit wins.

## 4. Roots and ownership

Discover a producer's configured storage location when supported; a commonly used default is only a discovery hint. Resolve `~/` using the authenticated user's home context without shell expansion. Do not evaluate substitutions, scripts, or arbitrary environment expressions.

Bind a discovered root to filesystem identity, mount generation, ownership, and the adapter's expected layout. Retain a display path separately. Reject a root whose ancestor or final component violates the reviewed traversal protocol.

A root must be on a filesystem that the mount flags report as local (`MNT_LOCAL`). A file action also needs a filesystem type of `apfs` or `hfs` ([ACTION_CONTRACTS.md](ACTION_CONTRACTS.md) section 7): a local exFAT, FAT, NTFS, or FUSE volume can be inspected, but its targets are refused at admission and before each step. A local external disk is local; a network filesystem and an automounter map (`autofs`, for example below `/net`) are not. The check reads the mount table with `getfsstat` and `MNT_NOWAIT`, which does not wait for a filesystem that does not answer. It compares the text of the root path with the mount points before the first call that uses the path, each mount point also at its second path through a firmlink of the data volume (a mount point below `/System/Volumes/Data` also below `/`, and a mount point below `/` also below `/System/Volumes/Data`), then examines each component from `/` with `lstat` and compares the device of each object with the table; a directory above the root must not be a symbolic link. The text comparison is exact. A mount point that matches the start of the path only with the case of ASCII letters ignored, or through a component that is not ASCII, and that is longer than the longest exact match, makes the locality of the path unknown: the default volume ignores case and normalization, so a path such as `/volumes/nas/x` can name an entry of the mount at `/Volumes/NAS`. A call is thus made only for a name in a directory on a local filesystem, so the check cannot start an automount or wait on a remote filesystem. A discovery refuses a root on a filesystem that is not local (`root_not_local`), and a root for which the table has no mount or cannot be read; the filesystem executor refuses such a root with the codes of [ACTION_CONTRACTS.md](ACTION_CONTRACTS.md) section 7. A path that a rule takes from a producer record, such as the project path of `xcode.inactive-derived-data` (section 11), has the same check before the rule examines it. A protected path and a user exclusion are compared also in their resolved form only when the text check shows them on a local filesystem; each other one is compared as given, with no call on it.

This build resolves an approved root of a declaration in this way. A root of the base `user_home` is below the home directory of the account record of the user, and a root of the base `svalnir_state` is below the state directory; each of the two has its symbolic links resolved first. For a root of the base `producer_configuration`, the discovery for an eviction reads no configuration of the producer: the root is the default location of the declaration below the home directory. A producer that is configured for a different location, for example Xcode with a custom DerivedData location, thus has no root, and the rule finds nothing for it. A root that does not exist gives no candidate and is not an error. A root that is a symbolic link, that is not a directory, or whose volume has no identity is not bound. The identity of a bound root is a digest of its path, its device and inode, its volume, and its mount generation, so a root that was replaced or mounted again has a different identity.

**Roots in locations that macOS guards** (backlog task `ACC-02`; in code, not validated on a host). macOS guards some locations of the home directory with a privacy control that only Full Disk Access opens: the data of another application in `Library/Containers` and `Library/Group Containers`, and each consent-gated area of [RESOURCE_MODEL.md](RESOURCE_MODEL.md) section 8 ("Consent-gated areas"). An approved root of the base `user_home` or `producer_configuration` carries `needs_full_disk_access` when its relative path is one of these locations or is below one (`ApprovedRoot::needs_full_disk_access` of `svalnir_core::rule`, with the table `GUARDED_HOME_LOCATIONS`). The declaration does not set the flag: it comes from the path, so a declaration cannot leave it out. The names are compared with the case of ASCII letters ignored. When the capability probe of [RESOURCE_MODEL.md](RESOURCE_MODEL.md) section 13 does not report Full Disk Access (`not_granted` or `unknown`), the discovery for an eviction and each inspection skip such a root with the stable reason `access_not_granted`: they do not open the root and do not read its metadata, and the root gives no unit. The result of the discovery or of the inspection is then not complete. With Full Disk Access, the root has the checks of each other root. The set of approved roots of an automatic operation has no root that carries the flag, so the agent reads no metadata of such a root for an automatic plan. `svalnir policy rules --format json` shows the flag of each root. A root of `container.build-cache` (`Library/Containers/com.docker.docker/Data`) and the container root of `application.cache-inventory` (section 12) carry the flag.

The inspection of a cache rule of section 10, from `pnpm.content-store` to `cocoapods.cache`, resolves its root of the base `producer_configuration` from the configuration files of the producer below the home directory. It reads one fixed top-level key of each file as text, for example `store-dir` of `~/.npmrc` and `GOCACHE` of the `env` file of Go. Only files below the home directory are read; a system file such as `/etc/homebrew/brew.env` is not. Before the read, the path of the file has the check of the local filesystem of this section, and a directory above the file must not be a symbolic link. The file must be a plain file with one name and the user as owner, of no more than 64 KiB, so a configuration file that is a symbolic link, or that is below one, is not read. A value must be an absolute path, or a path that starts with `~/` for a producer that expands it. A value with `$`, `` ` ``, or `%`, a relative path, a file that cannot be read, a key with two different values in one file, and two files that name different locations give no root, and the default location is not used in its place. When no file names a location, the root is the default location of the declaration. The inspection runs no producer tool and reads no environment variable: the environment of the agent or of a client is not the environment of the shell of the user, so a location that only an environment variable of that shell names is not seen. A resolved root is refused when the catalog of protected file locations protects it, when it overlaps a location that section 12 puts outside the rule (for example `GOMODCACHE` and the Homebrew Cellar), and when it or a directory above it below the home directory has a project marker such as `package.json` or `.git`. A unit is measured only when its layout marker is present, for example the file `CACHEDIR.TAG` of a uv cache. The discovery for an eviction does not use this resolution. The rules with an owner operation of section 9 use it, with the same checks of the root, for their scope root.

**Environment note.** Svalnir takes no root from the environment of a process. `clean inspect` in the CLI process reads the names of a documented list of variables that can move the cache of a producer, and adds a note to the row of a rule when such a variable is set and not empty in its own environment. The note names the variables and never prints a value. The list: `pnpm.content-store` (`npm_config_store_dir`, `PNPM_HOME`), `yarn.cache` (`YARN_CACHE_FOLDER`), `yarn.berry-cache` (`YARN_GLOBAL_FOLDER`, `YARN_CACHE_FOLDER`), `npm.content-cache` (`npm_config_cache`), `bun.cache` (`BUN_INSTALL_CACHE_DIR`, `BUN_INSTALL`), `go.build-cache` (`GOCACHE`), `go.module-cache` (`GOMODCACHE`, `GOPATH`), `uv.cache` (`UV_CACHE_DIR`, `XDG_CACHE_HOME`), `pip.cache` (`PIP_CACHE_DIR`, `XDG_CACHE_HOME`), `homebrew.download-cache` and `homebrew.cleanup` (`HOMEBREW_CACHE`), `cocoapods.cache` (`CP_HOME_DIR`), `mise.cache` (`MISE_CACHE_DIR`), `mise.installs` (`MISE_INSTALLS_DIR`, `MISE_DATA_DIR`), `cargo.registry-cache` (`CARGO_HOME`), `gradle.caches` (`GRADLE_USER_HOME`), `deno.remote`, `deno.npm`, and `deno.gen` (`DENO_DIR`), `nuget.packages` (`NUGET_PACKAGES`), `nuget.http-cache` (`NUGET_HTTP_CACHE_PATH`), `zig.global-cache` (`ZIG_GLOBAL_CACHE_DIR`), `hex.packages` (`HEX_HOME`, `MIX_HOME`), `rebar3.hex` (`REBAR_CACHE_DIR`), `rubygems.cache` (`GEM_HOME`, `GEM_SPEC_CACHE`), `maven.repository` (`MAVEN_REPO_LOCAL`), `swiftpm.cache` (`SWIFTPM_CACHE_PATH`), and `xcode.inactive-derived-data` (`DERIVED_DATA_PATH`). The agent and the GUI do not give the note.

The inspection of `project.dependency-directory` (section 12) has no default location. The inspection of `git.linked-worktree` (section 12) has the default locations of "Worktree folders of coding tools" below. Each inspection examines only the search roots that its caller gives: at most 16 paths, each a plain relative path below the home directory, with no empty, `.`, or `..` component, so the home directory itself is never a search root. A search root has the check of the local filesystem of this section, must be a directory with the user as owner, and is refused when the catalog of protected file locations protects it (for example `Library`, which contains the state directory) or a user exclusion contains it. The walk reads the directories below a search root breadth first, to a depth of 6, at most 50 000 directories and 100 000 entries of one directory, and for at most 60 seconds (120 seconds for the worktrees, with their queries); it follows no symbolic link, does not enter another device, a directory of another owner, or a protected or excluded directory. The walk of `project.dependency-directory` also does not enter a directory of its skip list (`.git`, `.hg`, `.jj`, `.svn`, and `.cache`) or a unit of a layout (section 12). The result names the bound that ended the walk. The walk examines a directory with `lstat` and reads it later by its path, so a directory that a same-user process replaces with a symbolic link between the two calls is read through the link. The walk only reads; the filesystem executor removes a unit with its traversal relative to open descriptors from the bound root ([ACTION_CONTRACTS.md](ACTION_CONTRACTS.md) section 7).

**Worktree folders of coding tools.** Owner decision of 2026-11-30: the caller of the inspection of `git.linked-worktree` adds each folder of this catalog that exists to its search roots, unless `[cleanup.projects].worktree_tool_folders` is `false` ([POLICY_SPEC.md](POLICY_SPEC.md) section 3). The documentation of each tool names its folder:

| Tool | Folder | Source |
| --- | --- | --- |
| `codex` (the Codex app) | `~/.codex/worktrees` | `$CODEX_HOME/worktrees`, with `~/.codex` as the default of `CODEX_HOME` ([Codex: worktrees][codex-worktrees], [Codex: advanced configuration][codex-home]) |
| `cursor` | `~/.cursor/worktrees` | [Cursor: using the CLI][cursor-worktrees] |
| `conductor` | `~/conductor/workspaces` | [Conductor: Git worktrees][conductor-worktrees] |
| `grok` (Grok Build) | `~/.grok/worktrees` | [Grok Build: worktrees][grok-worktrees] |

A folder that a setting of its tool moves (the worktree root of Codex, or another `CODEX_HOME`) is not in the catalog; the user names it as a search root. Claude Code makes its worktrees in `.claude/worktrees` of each repository ([Claude Code: worktrees][claude-worktrees]), so it has no folder here: the walk of a search root that holds the repository finds them. A tool whose documentation names no folder has no entry. A catalog folder is a search root with the source `tool_catalog` and the name of its tool, and each check of a search root of this section applies to it. A folder that does not exist gives no root and no error. A catalog folder counts toward the bound of 16 search roots: a folder that does not fit after the roots of the request is left out. A catalog folder in a search root of the request is left out as `in_search_root`, and the walk of that search root reads it with no tool name. A catalog folder is a place to look only: it never permits an automatic mode, and it gives no authority.

The roots of one request come from three sources, and the report of each root names its source:

- `[cleanup.projects].search_roots` ([POLICY_SPEC.md](POLICY_SPEC.md) section 3): plain relative paths below the home directory.
- `--root PATH` of `clean inspect` and of `clean plan --mode evict` ([INTERFACES.md](INTERFACES.md) section 4): an absolute path, or a path relative to the invocation directory. The client removes each `.` component and refuses a path with a `..` component (`invalid_search_root`): after a symbolic link, `..` names a different directory than the text shows, so the text is not resolved. The path must be an existing directory below the home directory and not the home directory; a path whose text is not below the home directory is compared again in its resolved form, so that `/var` and `/private/var` name one directory. A root that is not accepted gives `invalid_search_root` or `search_root_not_found`, and the command reads no directory. Each root then has the checks of a search root above. The root does not need to be in a Git work tree; each unit needs its repository (section 12, "Version-control evidence").
- The project roots that mise records, for `project.dependency-directory` only, unless the command has `--no-mise`. mise makes a symbolic link in `$XDG_STATE_HOME/mise/tracked-configs` (else `~/.local/state/mise/tracked-configs`) for each configuration file that it loads. The client reads the targets of at most 1,024 links and runs no mise command, reads no configuration file, and follows no link. The directory must be a directory with the user as owner, not a symbolic link. A link gives a project root only when its target is a plain absolute path (a relative target is relative to the directory of the link) below the home directory to a regular file. The project root is the directory of the file, as mise defines it: a file in `.config`, `.config/mise`, `.config/mise/conf.d`, `mise`, or `.mise` belongs to the directory above those directories. A global configuration gives no project root: a file below `$XDG_CONFIG_HOME/mise` (else `~/.config/mise`), and a file whose project root is the home directory. A dangling link (`target_absent`), a target outside the home directory (`target_outside_home`), an entry that is not a link (`not_a_link`), and a target with `.` or `..` (`target_not_plain`) give no project root, and the report names each such link.

A project root is a project directory, not a search root: the inspection examines the units of that directory only, and the walk reads no directory below it. Its repository must be the project directory itself, because the repository lookup stops at the root. So that no directory is walked twice, the request leaves out a root with the path of an earlier root (`repeated_root`), a search root below another search root, and a project root that is a search root or is below one (`in_search_root`); the comparisons ignore the case of ASCII letters. The report has each root that was left out, with the outcome `covered` and its reason, and the walk of the other root examines its units. The comparison of a root with the user exclusions ignores the case of ASCII letters too, and it is made again with the names that the filesystem stores, so that `--root ~/documents` is refused on a volume that ignores case when `~/Documents` is excluded (`root_excluded`). The request has at most 16 search roots and at most 256 project roots, else the command refuses it with `too_many_search_roots`. A request with no root gives `no_search_roots`.

**Suggested search roots.** `clean inspect --suggest-roots` lists the directories of a fixed list of usual names directly in the home directory (`Projects`, `projects`, `Developer`, `Development`, `dev`, `Code`, `code`, `src`, `Source`, `repos`, `Repos`, `git`, `GitHub`, `GitRep`, `workspace`, `Sites`) that are real directories (not a symbolic link) of the user and hold a project marker of the layout table or a `.git` entry in the directory or in a direct child (at most 1024 children are read; a folder with more children is reported with `complete: false`). The command writes nothing and changes no configuration; the user adds a suggested folder to `[cleanup.projects].search_roots` or uses it with `--root`. It refuses `--no-mise`, `--root`, and the other options of the project rule.

**Configured cache locations.** A cache that an environment variable or a setting of the producer moves is not found by the resolution above. The user names it in `[[cleanup.caches.locations]]` ([POLICY_SPEC.md](POLICY_SPEC.md) section 3, "Cleanup rule settings"): a `rule` and a `path` that is absolute or starts with `~/`, with no `.` or `..` component, that is not `/` and not the home directory. What the path names depends on the rule:

| Rule | The path names | Roots below it | Variable of the producer that it replaces |
| --- | --- | --- | --- |
| `cargo.registry-cache` | The Cargo home | `registry/cache`, `registry/src` | `CARGO_HOME` |
| `gradle.caches` | The Gradle user home | `caches` | `GRADLE_USER_HOME` |
| `maven.repository` | The local repository | The path itself | `maven.repo.local` in `MAVEN_OPTS` |
| `rubygems.cache` | The gem directory that holds `cache` and `specifications` | `cache` | `GEM_HOME` |
| `deno.remote` | The Deno directory | `remote`, `deps` | `DENO_DIR` |
| `deno.npm` | The Deno directory | `npm` | `DENO_DIR` |
| `deno.gen` | The Deno directory | `gen` | `DENO_DIR` |
| `nuget.packages` | The global packages folder | The path itself | `NUGET_PACKAGES` |
| `nuget.http-cache` | The HTTP cache folder | The path itself | `NUGET_HTTP_CACHE_PATH` |
| `zig.global-cache` | The global cache directory | The path itself | `ZIG_GLOBAL_CACHE_DIR` |
| `hex.packages` | The Hex home | `packages` | `HEX_HOME`, `MIX_XDG` |
| `rebar3.hex` | The rebar3 cache directory | `hex` | `REBAR_CACHE_DIR` |
| `bun.cache` | The install cache | The path itself | `BUN_INSTALL_CACHE_DIR` |
| `yarn.berry-cache` | The Yarn global folder | `cache` | `globalFolder` of `.yarnrc.yml` |
| `mise.cache` | The cache directory | The path itself | `MISE_CACHE_DIR` |
| `mise.installs` | The installs directory, with the marker `.mise-installs.toml` | The path itself | `MISE_INSTALLS_DIR` |
| `uv.cache` | The cache directory | The path itself | `UV_CACHE_DIR` |
| `pnpm.content-store` | The store directory | The path itself | `store-dir` |
| `go.build-cache` | The build cache | The path itself | `GOCACHE` |
| `go.module-cache` | The module cache | The path itself | `GOMODCACHE` |
| `homebrew.cleanup` | The Homebrew cache | The path itself | `HOMEBREW_CACHE` |
| `npm.content-cache` | The npm cache | The path itself | `npm_config_cache` |
| `yarn.cache` | The Yarn 1 cache folder | The path itself | `YARN_CACHE_FOLDER` |
| `pip.cache` | The pip cache | The path itself | `PIP_CACHE_DIR` |
| `conda.packages` | The package cache directory of conda, with the marker `urls.txt` | The path itself | `CONDA_PKGS_DIRS` |

Not in the list: `swiftpm.cache`, because Swift Package Manager has no variable for it. A table for it is refused. `mise.installs` (revision `r3`) and `nuget.http-cache` are in the list from backlog task `RULE-24`: the command of `mise.installs` names its scope root in `MISE_INSTALLS_DIR`, so a configured installs directory is the root that the command acts on, and a configured HTTP cache folder of NuGet needs the marker of `nuget.http-cache` (a child whose name has `$`).

A clear rule has its default roots and each configured root, and a configured root hides none of them; at most 16 locations for each rule. A rule with an owner operation acts on one scope root, so it has at most one location, and that location is its scope root in place of the root of the configuration files of the producer or the default; the fixed variable or argument of the command (`MISE_CACHE_DIR`, `GOCACHE`, `--cache-dir`, and so on) names that root to the producer. To run the command on the default root, the user removes the table. A configured root has each check of a default root: the ownership and the mode checks of this section (a local directory of the user with no symbolic link from `/`, and, for a root outside the home directory, no directory from the root up to `/` (not included) that the group or others can write, unless it is a sticky directory of `root`: `root_ancestor_writable`; the `/usr/local` of an Intel host that the group `admin` can write gives this refusal, and so does a Homebrew prefix with a group-writable directory above the gem directory), the catalog of protected file locations (`root_protected`), no overlap with a user exclusion, the marker of its producer (`clear_root_unmarked` for a clear rule, `owner_scope_unmarked` for an owner operation), the repository check of section 6 for each unit, and a check that a default root does not have: a location from which a directory up to the home directory (the home directory not included; up to `/` for a location outside it) has a `.git` entry gives no root, with `configuration_in_work_tree` (`configuration_in_work_tree_unknown` when a `.git` name cannot be examined for another reason than its absence), and a location in a project directory gives no root, with `root_in_project` (a directory from the location up to the same limit that has a project marker of `caches`, for example `package.json`, `Cargo.toml`, or `Package.swift`), because a repository or a project in the folder of a location can be the work of the user. Each root of the clear rules and of the owner operations has these checks, in the inspection and in the discovery of an eviction. The checks examine the locality of the path in the mount table before they probe a name, so no probe reaches a network filesystem or starts an automount (`root_not_local`, `root_locality_unknown`). A location may be outside the home directory (for example on an external volume); the root then has the same checks. A configured root permits no automatic mode: a clear rule has none, and the owner operations are manual. The admission of an owner plan and the check immediately before its step run the checks of a location of the scope root again, before the marker and the guards, so a `.git` entry or a project marker that a directory above the root got after the plan refuses the step. The plan and the inspection name the source of the root (`[[cleanup.caches.locations]]` of the configuration). No configuration of a producer is read for it.

Custom roots require positive classification. A user-selected project directory does not become disposable merely because it was entered as a cache path. Detect overlapping protected locations, mixed-use roots, unexpected mount crossings, and shared ownership.

Ordinary user caches are mutated as their owning user. Full Disk Access is an independent capability and does not turn the adapter into a general privacy-data service. Initial root-executed cleanup is restricted to helper-owned data or specifically reviewed administrator-controlled disposable namespaces. Root must not be used to force deletion through an arbitrary user-writable tree.

A shared cache needs an explicit multi-owner protocol. Shared capacity does not authorize another user's files. Acquire the required Svalnir resource leases, including host coordination for supported multiuser shared-domain automation, without pretending that these leases stop other applications from writing.

## 5. Common exclusions

The following families are outside generic automatic cache eviction:

| Family | Required treatment |
| --- | --- |
| Documents, Downloads, source repositories, user exports, photos, videos, and media libraries | Preserve; any manual removal uses a separately selected action |
| Backups, Time Machine data and snapshots, recovery copies | No automatic eviction through cache rules |
| Xcode archives, dSYM bundles, release artifacts, signing material | Preserve even when nested within a candidate build tree |
| Application databases, credential stores, browser profiles, and session state | Preserve; a future lifecycle integration requires its own contract |
| Whole app containers, application bundles, simulator devices/data, VM disks | No generic recursive removal |
| Persistent container volumes and database storage | Preserve regardless of apparent inactivity |
| Local model weights and user-curated offline assets | Preserve; memory unloading is a different action |
| Swapfiles and system-managed virtual-memory storage | Never cleanup candidates |
| Svalnir policy, grants, operation journals, and recovery state | Never selected by Svalnir's temporary-data rule |
| Unknown objects, special files, links, and unsupported filesystem behavior | Skip unless a specific reviewed rule supports them |

A dataless object, a cloud placeholder whose content is not on the disk, is an unsupported filesystem behavior of the last row: the filesystem executor removes no dataless file or directory, as a target or in a tree, and moves no dataless target to the Trash ([ACTION_CONTRACTS.md](ACTION_CONTRACTS.md) section 7), and the scanner reads only its metadata.

A path exclusion applies to the object selected and its descendants. Parent-directory deletion must not erase an excluded child. The adapter must select disjoint supported children or skip the indivisible parent.

These exclusions have two levels. OS-managed protected storage, swapfiles, and Svalnir's control-plane/recovery roots are hard exclusions for cleanup actions. Personal documents, media, archives, and similar user data are excluded from rule-mediated automatic eviction; a user may separately select eligible user-owned files for a manual Trash or explicitly authorized permanent-removal action under [ACTION_CONTRACTS.md](ACTION_CONTRACTS.md). That manual selection is outside this automatic rule catalog. The planned removal of a linked worktree (section 12) is also a manual action: the user selects one worktree, and no automatic path selects it. User-configured protections apply in their declared scope: global `[protections]` includes manual actions, while `[disk_guard.exclusions]` governs automatic disk-guard work. The default `[protections].excluded_paths` has the personal folders of the home directory, so a manual selection inside one of them needs a configuration that permits it ([POLICY_SPEC.md](POLICY_SPEC.md) section 12). Mandatory exclusions of a particular rule apply whenever that rule executes. A cleanup-rule grant or force flag cannot override the rule's exclusions or hard protected roots.

The catalog of protected file locations in `svalnir-core` has the hard exclusions that a path can establish. An entry is protected when it is one of these locations, is inside one, or contains one:

- The directories of the operating system: `/System`, `/usr` (not `/usr/local`), `/bin`, `/sbin`, and `/Library/Apple`.
- The virtual-memory storage: `/private/var/vm`, also with the spelling `/var/vm`.
- The state directory of Svalnir.

An entry is also protected when it is the home directory of the user or a directory that contains the home directory. An entry that contains a protected location is protected because its removal removes that location. The comparison ignores case, and it treats two different names as equal when one of them is not ASCII, so that a name in a different Unicode normalization form stays protected. The caller resolves symbolic links before it asks the catalog. An entry whose path the catalog cannot classify, or an entry for which the home directory or the state directory is not known, has an unknown protection and is not in a plan. At admission, the coordinator also needs the mount table for this check: when the mount table cannot be read, the protection of a file target or of an owner-operation target is unknown, and the plan is refused with `target_protection_unknown` ([ACTION_CONTRACTS.md](ACTION_CONTRACTS.md) section 4). The catalog can only add a protection. A location that is not in the catalog is not approved by that fact: the other exclusions of this section and the eligibility rules of section 6 apply.

Extensions and names are useful rejection hints, not complete semantic detection. A database without a familiar suffix remains a database; a directory named `Caches` may contain valuable data. Mixed or ambiguous content stays ineligible.

A new integration that needs to retire one of these protected families is a separately reviewed product capability. It cannot be introduced by weakening this table through ordinary cleanup parameters.

## 6. Candidate eligibility

A candidate is eligible only when every required predicate is satisfied:

1. The exact rule revision supports the observed producer and layout.
2. The root, volume, object identity, type, and owner match the rule.
3. The candidate is within the effective authorized scope.
4. The data's lifecycle establishes regenerability or intentional expiry.
5. Minimum age and required inactivity are established.
6. The activity and namespace protocols remain valid.
7. No hard or user exclusion overlaps the candidate.
8. The complete candidate unit and its work charge are known.
9. Capabilities, leases, durable recording, and execution budgets are available.
10. A fresh check immediately before the step still permits dispatch.

Use three-valued evidence: satisfied, not satisfied, and unknown. Unknown activity, ownership, cost, or classification cannot be treated as an affirmative result. The serialized values are `satisfied`, `not_satisfied`, and `unknown`. A candidate has one value for each of the ten predicates, and it is eligible only when each value is `satisfied`. A value that the reader does not recognize is not `satisfied`.

The candidate that the disk policy evaluates carries facts that derive from this evidence. Such a fact is affirmative only when its predicate is `satisfied`: a rule that is ready needs predicate 1, an owner that is the requesting user needs predicate 2, a target with no protected data class needs predicates 4 and 7, a known rebuild cost needs predicate 4, an inactive target needs predicate 5, a target with no product protection needs predicate 7, and a known work charge needs predicate 8. A fact also claims no more than the declaration of the exact rule revision: a rule is ready only for a layout that is validated for automatic eviction, a known rebuild cost is the cost of the declaration, an inactive time is not shorter than the quiescence time, and a known charge fits the candidate ceiling.

A rule establishes predicates 1, 2, 4, 5, 6, 7, and 8. The discovery for an eviction, which the agent and a client share, sets the three others for each candidate that the overlap resolution keeps:

| Predicate | Evidence of this build |
| --- | --- |
| 3 | `satisfied` when the catalog of protected file locations (section 5) gives `not_protected` for the unit. The discovery examines only a rule that the request selects (the approved rules of the disk guard, or the rule that the user names), under a root of its declaration. A protected unit gives `not_satisfied`; an unknown protection gives `unknown` |
| 9 | `satisfied`: the discovery read the root and the mount table. The coordinator reserves the budget, takes the leases, and records the admission before a step, and refuses the plan when one of them is not available |
| 10 | `satisfied`: the discovery examined the identity, the records, and the activity of the unit in this call. The coordinator reads the activity of the producer and makes the use check of section 6 again before each step ([ACTION_CONTRACTS.md](ACTION_CONTRACTS.md) section 7), and the executor compares the object with the plan before its call |

With no state directory, the hard exclusion of the control-plane state has no path: the discovery examines no rule, and its result is not complete.

### Age and use

File timestamps are observations, not ownership records or proof that data is unused. Atime alone is insufficient. Modification time alone does not establish whether a producer has an item open or intends to reuse it.

A rule declares whether its age derives from a producer index, Svalnir's own lifecycle record, or validated filesystem metadata. Record the source and uncertainty. Future timestamps, implausible clock shifts, or incomplete history must not prematurely expire a candidate. Monotonic time controls observation windows within the current epoch; persisted wall-clock dates require explicit restart handling.

### Activity and namespace safety

Prefer producer-supported lifecycle operations or a verified quiescence protocol. Process-name absence, one open-file scan, or a lock probe alone is not universal proof that no writer exists.

Descriptor-relative traversal, no-follow checks, identity comparison, and constrained mounts reduce substitution risk. They do not make a name check followed by unlink atomic. Moving an entry into quarantine also changes the source before any later check. Apple documents the general TOCTOU and cooperative-locking limitations in its [secure file-operation guidance][apple-races].

Before automatic mutation, the rule must document and test confinement. A deliberately disposable namespace may accept a documented residual race within that confinement; authorization alone does not establish it. An active or adversarial writable namespace without that evidence remains ineligible.

New entries discovered during execution are not silently added to a fixed plan. Unexpected replacement or growth invalidates the affected unit. Any protocol that can select the wrong entry despite its checks must state that residual risk in its promotion evidence.

### Use by a running process

The use check is a part of predicate 6 for each file rule. It is in addition to the producer evidence of the rule; it does not replace that evidence. A unit is in use when a process of the user does one of these:

| Kind of use | Evidence | Serialized value |
| --- | --- | --- |
| Open file | A file descriptor of the process refers to a vnode at or below the unit (`proc_pidfdinfo(PROC_PIDFDVNODEPATHINFO)`) | `open_file` |
| Mapped file | A memory region of the process maps a file at or below the unit (`proc_pidinfo` with the flavor `PROC_PIDREGIONPATHINFO2` of the kernel, which gives only the regions that map a file; a call that fails or finds no file is made again with the public flavor `PROC_PIDREGIONPATHINFO`. The private flavor is kept for its speed, owner decision of 2026-11-22: on one host it read the regions of 1079 processes in 0.3 s, where the public flavor needed 9 s, with the same paths. The fallback makes sure that it can add no miss) | `mapped_file` |
| Working directory | The working directory of the process is at or below the unit (`proc_pidinfo(PROC_PIDVNODEPATHINFO)`) | `working_directory` |
| Executable | The executable of the process is at or below the unit (`proc_pidpath`; for an executable with no current name, its text image by identity, below) | `executable` |
| Argument | An argument of the command line names a path at or below the unit (`sysctl` `KERN_PROCARGS2`) | `argument` |

A process of the user is a process whose effective or real user is the user of the discovery. The process that makes the check is not examined. The check compares paths by component and ignores the case of ASCII letters, so a difference of case gives a use and not a miss. Two components that differ and of which one has a byte that is not ASCII also match, because the default APFS volume ignores case and normalization: a name in a different normalization form, or with a different case of a letter that is not ASCII, counts as a possible use. This rule can report a use that does not exist; it must not miss one. It compares each path with the unit path as the discovery found it, with the unit path with its symbolic links resolved, and with the form of each of them below `/System/Volumes/Data`.

A path from the kernel is evidence only when the check can verify it. The kernel gives, with each open file, each mapped file, and the working directory, the device, the inode, and the link count of the vnode. It can also give a path that is not complete with a success status, for example for a path that is longer than `MAXPATHLEN`. A path that is in a scope of the check is a use, with no other check. The kernel builds a path from its last component to the root, and it stops at the first component that does not fit into the buffer of `MAXPATHLEN` (1024) bytes. A cut path thus starts with a component from the middle of the path. One component can have 255 UTF-16 units; on APFS that is at most 765 bytes in UTF-8 (255 characters of three bytes, measured: a name of 255 four-byte characters is refused, and 127 is the most). A cut result therefore has at least 1024 − 1 − (765 + 1) = 257 bytes. On the measured host, a file below a component of 765 bytes and one of 250 bytes gave a cut path of 266 bytes for an open file, of 264 bytes for the working directory, and of 270 bytes for a mapped region, each with a success status. A path that is not in a scope and is shorter than 257 bytes is complete, and it is evidence that the object was not in a unit at the time of the query. A later move of that object into a unit is a use that starts after the check. For a path of 257 bytes or more, the check reads the entries of `/` one time for each inventory. When the first component of the path is not an entry of `/`, the path is cut, and the process is unknown with no file query. Otherwise the path is evidence only when the file at that path now has the device and the inode of the vnode, with or without the resolution of a symbolic link at its end (`stat` or `lstat`). When the entries of `/` cannot be read, each such path is not verified. A vnode with no link (a file that was removed while it was open) is not in a unit. Each other path, and each vnode of an open descriptor or of a mapped region that has links and no path, makes the process unknown with the reason `path_not_verified`. The bound comes from the order in which the kernel builds a path, the size of the buffer, and the longest name of APFS; it is not a documented contract of the kernel. Promotion evidence must confirm it on each supported macOS version and for each filesystem of a root.

An argument names a path in these forms. The check does not follow a symbolic link in an argument.

- An absolute path, and a relative path when the working directory of the process is known; a relative path is joined to that working directory.
- The part after the first `=`, as in `NAME=PATH` or `--option=PATH`.
- The part after an option prefix of one or two characters after `-`, when that part is an absolute path, as in `-I/path` or `-o/path`.
- Each part of a list that `:` separates, as in `PATH=/a:/b`.
- The path of a `file://` URL, with the percent encoding decoded.

The check does not resolve `..` in an argument, because the directory before `..` can be a symbolic link. A path with `..` is a use of each unit that contains the part before its first `..`, and also of each unit that contains its form with each `..` applied to the component before it. A symbolic link before `..` that leads into a unit is a case of the blind spot of a symbolic link in an argument.

The check reads the arguments in memory only to compare them with the unit paths. It keeps no argument that does not name a path in a scope of the check, and it never stores, logs, or prints a command line. A use record has the PID, the executable name, the kind of use, and the path relative to the unit; for an argument, the record has only the first component of that relative path. It has no other part of the command line.

A process of the user has one of three states in the inventory. A process whose queries answer is examined. A process that refuses or fails a query, or that passes a bound of one process (its file descriptors, its memory regions, or the size of its arguments), is an unknown process. An unknown process can use each unit. A process that exits during the reading is not in the inventory; it uses nothing after it exits (owner decision of 2026-11-22). The check reads the start time of the process before and after its queries. When the process exited, it is not in the inventory. When the PID names a different process, the check examines the new process once more, and a second change makes it unknown.

A process is not visible, and does not block a unit, only when all of these are true (owner decision of 2026-11-22):

- Each failure of its queries is a refusal with `EPERM`; `EACCES` and each other failure keep it unknown. The refusal can be of the identity query, for example of a set-user-ID process such as `login`, or of a use query.
- No bound of one process was reached.
- Its executable (`proc_pidpath`) is on the sealed system volume: below `/System` but not below `/System/Volumes`, or below `/usr/libexec`, `/usr/sbin`, `/usr/bin`, `/sbin`, or `/bin`.
- Its running code is an Apple platform binary. The check finds the code of the process by its PID (`SecCodeCopyGuestWithAttributes` with `kSecGuestAttributePid`). It validates the dynamic signature against the requirement `anchor apple`, which only code that Apple signs satisfies, and it requires the platform identifier of the signing information (`kSecCodeInfoPlatformIdentifier`), which only code signed as part of an operating system release has. The check uses these documented Security framework calls and not the private `csops` call. A failed signature check keeps the process unknown.

A use that such a process gave before the refusal still blocks. The owner query comes before each use query, so the check makes no use query of a process of a different user.

The executable of a process can have no current name: `proc_pidpath` fails with `ENOENT` when the file was removed or replaced after the process started, for example by an update of its application, and the kernel knows no other name of the file. On the measured host, a file with another hard link gave the path of that link and no failure. Owner decision of 2026-12-01 (defect D-20 of host run 5, [VALIDATION.md](VALIDATION.md) section 14): the check then compares the executable by identity. It reads the text image of the process: the vnode of the first memory region that maps a file and has the execute permission. The query is the public flavor `PROC_PIDREGIONPATHINFO` of `proc_pidinfo`, from address 0, for at most 64 regions. The vnode has the device, the inode, the link count, and a path that the kernel gives. On the measured host, that path was the removed name, the path of the other hard link, or a cut name (`/tool` for a file whose other hard link was in a different directory). The check then applies these rules:

- A path of the text image in a scope of the check is a use, also with no link.
- A text image with no link has no name and is in no unit, so the process has no executable use.
- A text image with a link is outside each unit only when it has one link and the file at its path now has its device and inode, with no resolution of a symbolic link (`lstat`). The length of the path is no evidence here, because the path can be the removed name. A symbolic link at the path is not a name of the object.
- Each other text image with a link makes the process unknown with the reason `path_not_verified`.
- When the text image cannot be read, the process is unknown. This is the case when the query fails, or when no region of the bound maps a file with the execute permission.

The other evidence of the process (open files, mapped files, the working directory, and the arguments) is read as for each other process. The check is not weaker than with a name: a unit that holds the object of the executable through a different hard link has a use through the path of that link, or the process is unknown (`path_not_verified`). Each other failure of `proc_pidpath` keeps the process unknown. The system maps the main executable before the dynamic linker and the libraries, at a lower address, so the first such region is the main executable. This order is not a documented contract, and promotion evidence must confirm it on each supported macOS version. The build has this check, and it is not validated on a host.

The inventory as a whole is not complete when the process list cannot be read, when the list has no process of the user, when the clock gives no time, or when the inventory passes its bound of processes or of time.

The check has three results:

- `in_use`: the inventory has one use of the unit. This applies also when the inventory is not complete or has an unknown process.
- `not_in_use`: the inventory is complete, has no unknown process, and has no use of the unit.
- Unknown: each other case. The reason is the name of the gap of the inventory, or `process_not_readable` with the PID, the executable name, and the failed query of each unknown process. The unit is not a candidate.

The inventory is read one time for each discovery, after the walk of the roots and before the facts of admission, with the bound roots as its scope. The coordinator makes the check again for the unit of each step of an eviction, immediately before the call ([ACTION_CONTRACTS.md](ACTION_CONTRACTS.md) section 7). A unit that is in use is skipped with the reason `unit_in_use`, and a unit whose use is unknown is skipped with the reason `unit_use_unknown`.

The check has these known blind spots. Each one is a residual risk of each rule that uses the check, and a rule needs other evidence for it:

- A process that starts to use the unit after the check. The check before each step makes the window short; it does not close it.
- A service that is stopped now and uses the unit when it starts again, and a job that `launchd`, `cron`, or a different scheduler starts at a later time.
- A process of a different user. The check does not see it.
- An Apple platform process on the sealed system volume that refuses a query, for example `login` or a hardened agent of the user such as `routined` or `com.apple.quicklook.ThumbnailsAgent` (owner decision of 2026-11-22). Such a process can read a unit, for example to make a thumbnail, and the check does not see that use. The code is part of the operating system, so the risk is that the process reads a file that a removal then deletes, not that unknown code writes the unit. The code is found by its PID: a process that exits, and whose PID a new process takes before the use queries, is examined as the new process; the new process must also pass both conditions.
- A use with no open descriptor, no mapping, no working directory, no executable, and no argument at the time of the check: for example a tool that opens a file only for a short time, or a path in a configuration file or in an environment variable.
- An argument that names the unit through a symbolic link, also before a `..`.

A path does not show a use through a hard link. The inventory therefore also keeps the device and the inode, with no path, of each open file and mapped file whose verified path is outside the scope and whose vnode has more than one link (at most 16 384 for one inventory; an inventory with more is not complete, `linked_objects_truncated`). When no path shows a use of a unit and such an object is on the device of the unit, the check reads the entries of the unit with no symbolic link followed and on its device only, compares the inode number of each entry that is not a directory with those objects, and confirms a match with `lstat`; a match is a use. The reading is bounded to 1 048 576 entries and 10 seconds; a directory that cannot be read or a reached bound makes the unit `unit_use_unknown` with the reason `hard_link_check_incomplete`.

### Repositories in a unit

A directory that a tool makes, or that Git ignores, can hold a dependency that a person cloned with Git. The commits, the stash, and the changed files of that clone can exist only in that clone, and the enclosing repository does not show them. Thus a unit that holds a Git repository at any depth does not satisfy predicate 4.

- A unit holds a repository when an object with the name `.git` is at some depth below it, or is in it: a directory, a file that names the Git directory of a submodule or of a linked worktree, or an object of another kind. A unit also holds a repository when a directory in it, or the unit itself, is a Git directory with no `.git` name, as of a bare repository, a mirror, or a separate Git directory: it has `HEAD` as a file or a symbolic link, and `objects` and `refs` as directories. That is the test of Git for a Git directory, with no check of the content of `HEAD`. Each comparison of a name ignores the case of ASCII letters. The skip reason is `nested_repository` (category `protected_data`), and the skip names the first `.git` object or Git directory, relative to the unit.
- A directory that the check cannot read, a directory on another device, and a check that stops at a bound also refuse the unit, because such a directory can hold a repository.
- A check is a check of names at one time: a repository that a process makes in a directory after the last check of that directory is not seen. A Git directory outside the unit whose `core.worktree` names a directory in the unit leaves no Git object in the unit, so no check finds that work tree. Each is a residual risk of each revision.

| Point | Check |
| --- | --- |
| The measurement of a unit in a discovery (`svalnir.expired-temporary`, `xcode.inactive-derived-data`) | The scanner reads each entry of the unit. A `.git` entry or a Git directory adds `nested_repository` and makes predicate 4 `not_satisfied`. A discovery that examines only the known candidates measures no tree again (section 7), so it does not do the check again; the executor does |
| The inspection of `project.dependency-directory` (section 12) | The measurement of the unit with the scanner does the check, with no second walk. A repository, a region that the scan could not read, a mount boundary, and a scan that is not complete refuse the unit: the outcome is `repository_refused` with the reason and the path relative to the unit, and no size is reported. For a unit of `swiftpm-build` or `xcode-project-derived-data` with a repository, the walk below examines the unit again with the exception for the checkouts of Swift Package Manager |
| The filesystem executor, for a directory target of `EvictRegenerableData` | The measurement of the tree, before the first removal call, refuses the whole tree with `nested_repository` (family `eligibility`), and nothing is removed. The removal pass then reads the names of each directory again immediately before it removes the entries of that directory. When a `.git` name or a Git directory appeared there after the measurement, it removes no further entry of the tree: the entries that it removed before stay removed, the new repository and the directories above it stay, and the result has `nested_repository` ([ACTION_CONTRACTS.md](ACTION_CONTRACTS.md) section 7). The exception is the list of admitted repositories of a manual plan (below): a Git object is not refused when its path relative to the target and its identity are in that list. The executor runs no Git query |
| `clean plan` in the `trash` and `permanent` modes | A target of `DeleteSelectedFiles` or `MoveToTrash` is not refused: the user selected that entry. `clean plan` walks each selected directory (at most 256) and lists each one that holds a repository, or that the walk could not examine completely, in `repository_warnings` with the code and the path relative to the entry; the text output shows a warning ([INTERFACES.md](INTERFACES.md) section 4) |

The walk of `clean plan` and of the exception below has a depth bound of 64, an entry bound of 2,000,000, and a time bound (10 s for `clean plan`, 60 s otherwise). It follows no symbolic link, does not enter another device, does not enter a Git directory, and reads each name relative to an open directory. It opens the unit from `/` one component at a time, so a unit path with a symbolic link is refused (`repository_check_unit_unavailable`); `clean plan` walks the selected entry with its symbolic links resolved, because its result is a warning only.

**Checkouts of Swift Package Manager.** Swift Package Manager keeps a clone of each remote dependency in `checkouts/IDENTITY` of its build directory and a bare mirror in `repositories/NAME`, and it makes both again from the pins of `Package.resolved`. For a unit with that layout, a repository with a `.git` directory directly in the `checkouts` directory does not refuse the unit when each of these is true:

1. Its `.git` directory, read with no symbolic link followed, is the object that the walk measured (else `repository_identity_changed`).
2. A pin of `Package.resolved` has the identity of the checkout: the name of its directory in lower case. The check reads versions 1, 2, and 3 of the file, from a regular file of no more than 1 MiB.
3. `HEAD` is the revision of the pin.
4. The configuration of the repository names no filter driver (`filter.*`). No command-line value turns off a filter driver, and `git status` can run it on a changed file. The other keys that can run a program for the queries are turned off on the command line of each query: `core.fsmonitor`, `core.hooksPath`, `log.showSignature`, `gpg.program`, `gpg.ssh.program`, `gpg.x509.program`, `credential.helper`, and `protocol.allow`; the environment permits no transport and no pager. The filter check is thus one of two controls, not the only one.
5. The one remote of the checkout, `origin`, is the location of the pin, or is a mirror directly in the `repositories` directory beside `checkouts` that the mirror conditions below accept for that pin. Two absolute paths must name the same directory; two URLs must be equal, apart from one trailing slash.
6. The checkout has no stash and no linked worktree (`.git/worktrees`). Each `.git` file below the work tree of the checkout and each Git directory in `.git/modules` is a submodule that the submodule conditions below accept; else the checkout is refused.
7. `git status` reports no changed, untracked, or ignored file, and no file has the `assume-unchanged` or the `skip-worktree` flag.
8. `core.logAllRefUpdates` is not false, and each entry of the reflogs of the remote-tracking references of `origin` is a fetch or a clone: a push from the checkout leaves another entry.
9. Each commit of its references and reflogs is reachable from a remote-tracking reference of `origin`, from `HEAD` (with a pin only), or from a tag that the mirror has with the same object.
10. The Git directory is queried twice for its identity: before the Git queries and after the last query, so a swap during the queries refuses the checkout (`repository_identity_changed`).

A Git directory directly in the `repositories` directory, a mirror, does not refuse the unit when its Git directory is the object that the walk measured (before and after the Git queries), it is bare, its one remote is the location of a pin (in the check with no pins: a remote URL), the remote has `mirror = true`, as Swift Package Manager writes it, the Git directory has no `worktrees` and no `modules` entry, no commit is only in its reflogs (`rev-list --reflog --not --all` is empty), and each entry of its reflogs is a fetch or a clone. An entry of a reflog with an empty subject is not a fetch. A bare repository records no reflog by default, so a push into a mirror from another repository leaves no record: that is a residual risk of the exception.

**Submodules of a checkout.** Backlog task `EXE-03` (in code, not validated on a host): Swift Package Manager initializes the submodules of a dependency in its checkout. The work tree of a submodule is a directory below the work tree of the checkout with a `.git` file, and its Git directory is in `.git/modules/NAME` of the checkout. A submodule does not refuse the unit when each of these is true:

1. The `.git` file and the Git directory are the objects that the walks measured: the walk of the unit for the `.git` file, and a walk of `.git/modules` of the checkout, with the rules of the walk of the unit and a time bound of 10 s, for the Git directory. A `.git/modules` that the walk cannot open with no symbolic link, for example a symbolic link or a file, refuses the checkout (`nested_repository`). Each is queried again for its identity after the last Git query of the submodule (else `repository_identity_changed`).
2. The `.gitmodules` file at the `HEAD` of the checkout, read from the commit and not from the work tree, gives the path of the submodule, relative to the work tree of the checkout, exactly one name, and that name has exactly one path and one URL (else `swiftpm_submodule_not_listed`). The tree of `HEAD` has a submodule entry (mode `160000`) at that path (else `swiftpm_submodule_not_listed`).
3. The `.git` file is a regular file of no more than 4 KiB that has one line `gitdir: PATH`. `PATH`, joined to the directory of the `.git` file when it is relative and with each `..` applied to the component before it, is `.git/modules/NAME` of the checkout, and `PATH` with its symbolic links resolved is the measured Git directory, so a symbolic link before a `..` does not lead to another directory (else `swiftpm_submodule_git_directory_not_valid`). The check reads the file again after the Git queries of the submodule and makes both comparisons again.
4. The Git directory of the submodule has no `modules` entry: a nested submodule is refused (`swiftpm_nested_submodule`).
5. `HEAD` of the submodule is the commit that the tree of `HEAD` of the checkout records at its path (else `swiftpm_submodule_revision_not_recorded`).
6. The one remote of the submodule, `origin`, has one URL, and that URL and the URL of `.gitmodules` name the same location by the rule of condition 5 of the checkout. A relative URL in `.gitmodules` thus refuses the submodule. In the check with no pins, the URL of `.gitmodules` must also be a remote URL. Else the reason is `swiftpm_submodule_location_not_valid`.
7. The submodule passes the Git checks of the checkout with its own Git directory and work tree: no filter driver, no linked worktree, no stash, a clean `git status` with no hidden flag, a reflog that is not off, reflogs of the remote-tracking references of `origin` that have fetches and clones only, and each commit of its references and reflogs reachable from a remote-tracking reference of `origin` or from its `HEAD`. `HEAD` is the recorded commit of condition 5, which the commit of the checkout restores. The reasons are the reasons of the checkout.

Each Git directory in `.git/modules` must be the Git directory of a submodule that the walk of the unit found and accepted. A Git directory there with no such `.git` file, for example of a submodule that a person removed from the work tree, and a `.git` object in `.git/modules`, refuse the checkout (`swiftpm_submodule_not_listed`, `nested_repository`). A submodule whose Git directory is a `.git` directory in its own work tree, as an old Git makes it, refuses the unit (`nested_repository`). Each path of `.gitmodules` at `HEAD` whose submodule the check did not accept, for example a submodule that is not initialized, must be absent or an empty directory: `git status` of the checkout does not read that directory, so a file there is not seen (else `swiftpm_submodule_directory_not_empty`). The refusal of a submodule names the work tree of the submodule, relative to the unit. A bare mirror with a `modules` entry stays refused.

Residual risks of the submodule conditions: the recorded commit of a submodule is not compared with its remote, so a commit that the checkout records and that only this host has is removed with the submodule; and a submodule entry of the tree with no path in `.gitmodules` is not examined, so a file in its directory is not seen.

Each other repository refuses the unit. The refusal gives a stable reason, for example `swiftpm_revision_not_pinned`, `swiftpm_checkout_changed`, or `swiftpm_reflog_not_fetch`, and the path of the repository relative to the unit. The checks use the trusted Git executable and the fixed environment of the read-only queries of section 12; without that executable, each checkout and each mirror is refused (`swiftpm_git_unavailable`). A checkout or a mirror with no remote `origin` is refused in the check with no pins (`swiftpm_origin_missing`). For `.build` beside `Package.swift`, the pins are in `Package.resolved` beside `Package.swift`. For a project directory of `DerivedData`, the checkouts are in `SourcePackages/checkouts`, and the pins are in the workspace that `WorkspacePath` names: `xcshareddata/swiftpm/Package.resolved` of a workspace, `project.xcworkspace/xcshareddata/swiftpm/Package.resolved` of a project, or `Package.resolved` of a package directory.

**Checks with no pins.** A unit of `xcode.inactive-derived-data` and a child of `swiftpm.cache` have no `Package.resolved` of a project. For these, the check has no pins and tests the clones in another way. The check applies to a checkout in `SourcePackages/checkouts` and to a mirror in `SourcePackages/repositories` of an orphan project directory, and to a bare clone directly in the `repositories` directory of the shared cache. It requires the remote `origin` with one URL (else `swiftpm_origin_missing`), and that URL must be a remote URL, or the path of a mirror directly in the `repositories` directory beside `checkouts` that the mirror conditions accept and whose own origin is a remote URL; an origin that is a local path of another kind gives `swiftpm_origin_missing`. A mirror with a local origin is refused (`swiftpm_location_not_pinned`). `HEAD` and each commit of the references and reflogs of a checkout must be reachable from a remote-tracking reference of `origin`, or from a tag that the mirror beside it has with the same object. A mirror has the check of the mirror conditions only: no commit is only in its reflogs, and its reflogs have fetches and clones only; the check does not require that a remote-tracking reference of `origin` holds each commit of a mirror. No condition tests a pin.

Residual risk of the check with no pins: it trusts the local `refs/remotes/origin/*` and the references of the mirror. A commit on a branch that the server deleted, and that a fetch with no prune keeps, is reachable from such a reference, so the check accepts the clone and the eviction removes it.

**Admitted repositories of a manual plan.** The result of a check that accepts a unit is a list of admitted repositories. Each entry of the list has the path of the Git object relative to the target, a kind (`checkout`, `bare_mirror`, `submodule`, or `submodule_git_file`), and the file identity of the Git directory, or of the `.git` entry, as the check measured it. These rules apply:

- Only a plan of the class `EvictRegenerableData` has the list, and only a manual plan. An automatic plan with a non-empty list is a plan error. The list has at most 256 entries (the walk reports at most 256 repositories, the same bound), and each path is relative, canonical, and unique. The list is a part of the file binding and of the plan digest ([ACTION_CONTRACTS.md](ACTION_CONTRACTS.md) section 3).
- The filesystem executor still refuses each `.git` object and each Git directory, unless its path relative to the target and its identity are in the list. It measures the identity on the open descriptor, and with `fstatat` for a `.git` entry. It reads the Git objects of each directory again before it removes the entries of that directory, and it halts on a Git object that is not admitted with the same identity (`nested_repository`).
- The check before each step examines the unit again (`recheck_admitted`). It must give exactly the sealed list. If not, the step has the outcome `repository_changed`, also for a new repository that the list does not name. Without the Git executable, the check is `unknown` with the reason `git_unavailable`.
- An accepted submodule gives two entries: its `.git` file (kind `submodule_git_file`) and its Git directory in `.git/modules` of the checkout (kind `submodule`). The plan check refuses a `checkout` entry whose path does not end with a `.git` name, a `submodule` entry whose path is not below `.git/modules/` of a `checkout` entry, and a `submodule_git_file` entry whose path does not end with a `.git` name or is not below the work tree of a `checkout` entry and outside its `.git` directory.
- The executor admits each Git object only with its kind: a `.git` directory with the kind `checkout`, a `.git` file with the kind `submodule_git_file`, and a Git directory with no `.git` name, or the `.git` directory of a checkout as a Git directory, with the kind `checkout`, `bare_mirror`, or `submodule`. A `.git` object of another type is never admitted.
- The path of a checkout has the name of its `.git` entry as the walk read it from the directory, so a `.GIT` directory on a volume that ignores case matches the exact name comparison of the executor.
- A rule or a layout with no check of the admitted repositories (each rule except the clear rules, the layouts `derived-data-orphan-v1`, and `project.dependency-directory`) refuses a step whose plan lists an admitted repository, with `repository_changed`.
- The check before a step runs a walk of at most 60 s, one walk of at most 10 s of `.git/modules` for each checkout, and bounded Git queries inside the coordinator. It does not observe the stop signal: the coordinator reads the stop conditions at the next boundary of a step, so a stop request waits for the check, which is bounded by the walk limits above and by the time bound of 10 s of each Git query.
- A discovery for an automatic eviction applies no exception. It stays fail-closed: the plan validation refuses admitted repositories in an automatic plan, and the executor refuses each repository that is not admitted.
- Residual risk: a commit that a person makes between the check before the step and the removal is lost.

The units of `xcode.inactive-derived-data` of the layout `derived-data-project-v1` are below `Build` and `Index.noindex` and never include `SourcePackages` (section 11), so it has no exception. The layout `derived-data-orphan-v1` of that rule (section 11), the layouts `swiftpm-build` and `xcode-project-derived-data` of `project.dependency-directory` (section 12), and the child `repositories` of `swiftpm.cache` (section 12) use the exception in a manual eviction. The inspection of `project.dependency-directory` reports the same result. The exception has fixture tests only; no host run exists.

### Hard links in a unit

A regular file with more than one name (`st_nlink` above 1) is a hard-linked object. The removal of one of its names frees no storage while another name keeps the object. Each layout of a rule declaration has one hard-link policy:

| Policy | Unit with a hard-linked object |
| --- | --- |
| `refuse` (the default) | Refused with the reason `hard_linked` |
| `confined` | Accepted only when the measurement finds each name of each hard-linked object in the unit: the number of names that it finds is equal to the link count of the object. Otherwise refused with the reason `hard_linked` |
| `shared` | For a manual eviction only. Accepted also when a hard-linked object has a name outside the unit, for example a file that a package manager linked from its store. Such an object has a reclaim estimate of 0; the measurement gives its allocated bytes apart (`linked_outside_bytes`). An object with each of its names in the unit is counted as for `confined` |

Rules for the `confined` policy:

- A layout gets `confined` only when the documentation or the source of its producer shows hard links between names inside the directory of the unit. Each other layout, except a layout with `shared` (below), each layout of unmarked units other than `cargo-target+unmarked`, and `user-configured` have `refuse`.
- The measurement of the unit counts the names of each object by its device and inode. A link count that is larger than the names found (a name outside the unit), a link count that changes between two names of one object during the measurement, and an object above the tracking bound of the measurement (262,144 objects; the region makes the measurement incomplete) refuse the unit.
- The measurement counts a confined object one time: in the allocated and logical totals, in `work_bytes` (section 7), and in the private allocated bytes ([RESOURCE_MODEL.md](RESOURCE_MODEL.md) section 8). The item part of the charge counts each name, because each name is one removal call.
- `shared` (owner decision of 2026-11-30, backlog task `EXE-05`; in code, not validated on a host): a layout gets it only when the documentation of its producer shows that the producer links the files of the unit from a store or a cache outside the unit. A rule declaration with a `shared` layout has no automatic eviction mode, and the declaration check refuses the combination; sealing refuses a plan with the trigger of an automatic incident and a target with `shared`. The measurement counts the names of each object as for `confined`, and the same changes of a link count and the same tracking bound refuse the unit. An object with a name outside the unit adds 0 to the reclaim estimate, also when the private allocated bytes are not available, and its allocated bytes are in `linked_outside_bytes`. `clean plan --mode evict` shows the sum apart from the estimate; the sealed plan explanation, `clean show`, and the Cleanup section of the window show only the estimate, which leaves such objects out. A known candidate whose measurement a discovery carries (section 7) keeps the estimate of that measurement: a name that a producer adds outside the unit after it changes no time of the unit, so the result can remove fewer bytes than the estimate. Its bytes stay in `work_bytes` one time, because the removal of its names is work. The removal removes only the names in the unit: the object stays through its name outside, and the store is never a target of this path.
- A unit with a hard-linked object whose name is outside the unit stays refused for each layout with the `refuse` or the `confined` policy.
- The check runs at discovery, and a new discovery runs it again. A known candidate whose measurement the discovery carries (section 7) is not counted again: a name that is added outside the unit changes no time of the unit directory. The plan binds the policy of the layout in the file binding of each target, the authorization compares it with the declaration, and the filesystem executor counts the names of each hard-linked file of the tree again before its first removal call and refuses the step when a name is outside the tree ([ACTION_CONTRACTS.md](ACTION_CONTRACTS.md) section 7). A step with the `refuse` policy and a hard-linked file is refused before its first call. A step with the `shared` policy does not refuse a name outside the tree, and the check before each call of the removal stops at a link count that is larger than the names that the measurement found, in the tree and outside it, less the earlier calls of the step: a name that appears after the measurement stops the removal, as for `confined`.

The layouts with the `confined` or the `shared` policy in this build:

| Rule | Layout | Source |
| --- | --- | --- |
| `project.dependency-directory` (revision r8 and later) | `cargo-target` (`confined`), and from revision r12 `cargo-target+unmarked` (`confined`) | The incremental compilation of the Rust compiler keeps session directories below `target`. Its documentation of these directories states that a new session can hard-link the unchanged files of the previous session directory, and its file utility makes a hard link before it copies |
| `project.dependency-directory` (revision r10 and later) | `node-modules`, `python-venv`, `python-venv-plain`, `tox`, `nox`, and `pixi` (`shared`) | The layouts with the reclaim basis "linked into projects" (section 12). pnpm and Bun document that they link package files from their store, with hard links where a clone is not available; uv, and the tools that use it for an environment, document a hard-link mode from the cache of uv. The unmarked layouts of these names and `user-configured` keep `refuse` |

Each layout of this build stays `proposed` (section 2), so no released build evicts a unit with a hard-linked object. The policy has fixture tests only; no host run exists.

### Project activity

A rule for the generated data of a project (section 12) uses the project activity as a part of predicate 5. The project activity tells when a person or a coding agent last worked in the project. A rule prefers a project that nobody worked on for the quiet period. The project root is the top directory of the work tree of the repository of the unit (section 12, "Version-control evidence").

The project activity has three sources:

| Source | Evidence | Serialized value |
| --- | --- | --- |
| Git | The newest modification time of the two files that `git rev-parse --git-path logs/HEAD --git-path HEAD` names: the reflog of `HEAD` and `HEAD`. A commit, a checkout, a reset, a rebase, and a merge change these files. The index is not used, because `git status` writes it | `git_head` |
| Claude Code transcripts | The newest modification time of a `.jsonl` file in a folder of `~/.claude/projects` and of `PROJECTS` for each entry of `[cleanup.projects].claude_config_dirs` (`PROJECTS` is `DIR/projects`) whose name matches the encoded project root (see below), and in the subfolders of that folder to a depth of two | `claude_code_transcripts` |
| Paseo agents | The status of each agent that `paseo ls --json --global --background` lists | `paseo_agents` |

The Git query is a built-in command of the verified Git executable of section 12. It runs with the fixed environment and arguments of that section, so it runs no program from the configuration of the repository. A relative path of the output is relative to the work tree. The source reads the metadata of each of the two files, and does not follow a symbolic link at the end of a path. When one file exists and the other does not, the time of the file that exists applies. When neither file exists, the source fails with `git_head_missing`: a repository with no `HEAD` gives no evidence of quiet. A file whose metadata cannot be read makes the source fail with `git_head_not_readable`. The Git source thus always gives a time or a failure, never "no evidence".

The encoded name of a directory is its absolute path with each UTF-16 code unit that is not an ASCII letter or an ASCII digit replaced by `-`. A character outside the Basic Multilingual Plane, for example an emoji, has two code units and thus gives `--`. Claude Code 2.1.330 keeps an encoded name of at most 200 code units. It cuts a longer name to its first 200 code units and adds `-` and a hash of the path. On the measured host (owner observation of 2026-11-22), the folder of `/Users/NAME/GitHub/svalnir` is `-Users-NAME-GitHub-svalnir`, and the folder of `/Users/NAME/GitHub/svalnir/.claude/worktrees/W` is `-Users-NAME-GitHub-svalnir--claude-worktrees-W`.

A folder matches the project root when its name, with the case of ASCII letters ignored, is the encoded root or starts with the encoded root and `-`. For an encoded root of more than 200 code units, the source uses its first 200 code units in place of the encoded root, so a folder that Claude Code cut matches. The source does not compute the hash: each root with the same first 200 code units matches the folder. The source encodes the root as the walk found it and in its resolved form. When the Unicode NFC and NFD forms of a path differ, the source encodes each form too, because the spelling that Claude Code received is not known. The encoding is not reversible. A sibling such as `app-two` thus matches the root `app`. Each of these rules can only make a root more active, never more quiet. A transcript folder that has no transcript gives no evidence; that is the only source that can give "no evidence". The source reads only the names of directory entries and their metadata. It never opens a transcript and never reads its content. That limit is for this project activity source; the session source of [RESOURCE_MODEL.md](RESOURCE_MODEL.md) section 11, which is planned and not in this build, can read the content of a transcript (owner decision of 2026-11-30). It reads `~/.claude/projects` and the folder `projects` of each entry of `[cleanup.projects].claude_config_dirs` ([POLICY_SPEC.md](POLICY_SPEC.md) section 3); an entry that is equal to `~/.claude` is not read a second time. It does not read the variable `CLAUDE_CONFIG_DIR`, because the environment of the agent or of a client is not the environment of the shell in which the user runs Claude Code. The package cache rules of section 12 read no environment variable for the same reason. The key `claude_config_dirs` is the way to name a configuration folder that is not `~/.claude`; a folder that no entry names is not seen. A `projects` folder that does not exist gives no evidence. A `projects` folder that cannot be read, that is not a directory, or whose read passes a bound makes the source fail. The read has a bound of folders for each `projects` folder and a bound of entries for each project across all the `projects` folders, and does not follow a symbolic link.

The Paseo source is off unless the configuration turns it on (`[cleanup.projects].paseo_agents`, [POLICY_SPEC.md](POLICY_SPEC.md) section 3). When it is on, the source runs `paseo` from one candidate path only. When `[cleanup.projects].paseo_executable` is set, that path is the only candidate. Else the candidates are `/usr/local/bin/paseo` and `/opt/homebrew/bin/paseo`, in this sequence. The source never takes `paseo` from `PATH`. The trust rule is the rule of the executables of the owner operations (section 9): the resolved file and each directory above it have the superuser or the user as owner and permit no write by the group or by others. It is not the root-only rule of the Git executable, because a Paseo that a user installs is in a directory of the user. Before the source resolves a symbolic link, each directory above the candidate path must pass the same rule and must not be a symbolic link; else the source fails with `paseo_not_trusted`. The source then resolves the link and applies the rule to the resolved file. The check reads the metadata and the first 256 bytes of each file, through a descriptor that it opens with no symbolic link and compares with the path. It computes no digest.

A Mach-O executable runs directly with `PATH=/usr/bin:/bin`. Paseo is an npm package (`npm install -g @getpaseo/cli`), so the file is usually a script that starts with `#!/usr/bin/env node`. A script needs an interpreter that is a Mach-O executable and that passes the same trust rule:

- For `#!/usr/bin/env NAME`, the interpreter is the file `NAME` in the directory of the candidate path before its symbolic link is resolved. That directory passed the rule above. The source does not search `PATH`.
- For a `#!` line with an absolute interpreter, the interpreter is that path.
- A file that is not a Mach-O executable and has no valid `#!` line, for example a `#!` line with an option or with more than one argument, gives `paseo_not_executable`.
- The command is `INTERPRETER SCRIPT ls --json --global --background`, and `PATH` is the directory of the resolved interpreter, then `/usr/bin:/bin`.
- An interpreter that does not exist gives `paseo_interpreter_not_found`. An interpreter that fails the trust rule or is not a Mach-O executable gives `paseo_interpreter_not_trusted`.

The command has fixed arguments, an empty environment with `HOME`, the `PATH` above, `LC_ALL=C`, and `NO_COLOR=1`, a deadline of 15 seconds, a process group of its own that the source stops at the deadline, and an output bound of 1 MiB. The output must be a JSON array of objects. Each object must have a `status` of `initializing`, `running`, `idle`, `error`, or `closed`, and a `cwd` that is a string, `null`, or absent. A `cwd` that starts with `~/` is relative to the home directory. A `running` or `initializing` agent whose working directory is the project root or below it makes the project busy. An `idle`, `error`, or `closed` agent does not. The command starts as a read query of the owner executor (section 9): with the responsibility disclaim of TCC, so that Paseo, its interpreter, and the modules that it loads do not get the privacy access of the agent, which can have Full Disk Access ([THREAT_MODEL.md](THREAT_MODEL.md) section 1); suspended, with the main text of the process compared with the checked Mach-O file (the executable, or the interpreter of a script) before it runs, so a replacement of that file after the check never runs; and with the output, the deadline, and the process group above. Without the disclaim, no process starts (`paseo_not_started`), and a main text that is not the checked file gives `paseo_not_trusted`. The script is bound by path only, and the check of the script file does not authenticate the modules that the interpreter loads: these are files of the user, which a process of that user can change. These are residual risks of the source, which the disclaim keeps from the privacy access of the agent.

A project is in one of three states:

| State | Condition | Predicate 5 |
| --- | --- | --- |
| `busy` | The Paseo source is on, and it lists a `running` or `initializing` agent in the project, or it fails | `not_satisfied` |
| `quiet` | The project is not busy, the newest time of the sources is known, each source that ran gave a result, and the newest time is at least the quiet period before the wall-clock time of the assessment | `satisfied` |
| `active` | Each other case | See the next table |

A project that is not `busy` is `active` in these cases, which the assessment examines in this sequence. The first case that applies gives the reason:

| Reason | Condition | Predicate 5 |
| --- | --- | --- |
| `clock_unknown` | The clock gives no wall-clock time | `unknown`, also when a source gives a time |
| `recent_activity` | A source gives a time that is less than the quiet period before the assessment. A time after the assessment, for example from a clock change, is also in this case | `not_satisfied` |
| `activity_source_failed` | A source failed: the Git query failed, its output is not usable, or neither file exists; a `projects` folder of the transcripts exists and cannot be read, is not a directory, or passed its bound | `unknown`, also when the other source gives a time that is older than the quiet period |
| `no_activity_evidence` | No source gives a time. An unknown last activity is never a quiet project | `unknown` |

The Paseo source fails, and makes each project `busy`, when it is on and one of these is true. The reason of the failure is the reason of the state of each project, so the report of each unit shows why each project is busy:

| Reason | Condition |
| --- | --- |
| `paseo_not_installed` | No candidate path has an executable |
| `paseo_not_trusted` | An executable exists, and it, a directory above the candidate path, or a directory above the resolved file fails the trust rule |
| `paseo_not_executable` | The file is not a Mach-O executable and has no valid `#!` line |
| `paseo_interpreter_not_found` | The file is a script, and its interpreter does not exist |
| `paseo_interpreter_not_trusted` | The interpreter exists, and it fails the trust rule or is not a Mach-O executable |
| `paseo_not_started`, `paseo_timeout`, `paseo_signaled`, `paseo_read_failed` | The command does not start, passes its deadline, ends with a signal, or its output cannot be read |
| `paseo_failed` | The command ends with a status that is not 0 |
| `paseo_output_too_long` | The output is longer than 1 MiB |
| `paseo_output_not_array`, `paseo_entry_not_object`, `paseo_entry_status`, `paseo_entry_cwd` | The output is not a JSON array, or an entry has the wrong form |
| `paseo_agent_without_directory` | A `running` or `initializing` agent has no absolute working directory, so the source cannot tell in which project the agent works |
| `home_unknown` | The home directory is not known |

A project that the source lists as running is `busy` with the reason `agent_running`. The check before each step of an eviction (section 12, "Check before a step") asks Paseo again. Fail closed: an agent can work in each project. A `busy` project is never a candidate, also when a later mode permits a selection of an `active` project.

A project with no transcript folder has no transcript evidence. The Git source then decides alone.

The project activity does not show these. Each one is a residual risk of a rule that uses it. The use check ("Use by a running process") sees a running process only:

- An edit of the files of the work tree that is not committed.
- A build, a test, or an install. These do not change `HEAD` or its reflog.
- An editor, an IDE, or a coding agent other than Claude Code and Paseo.
- A service or a scheduled job that uses the project.
- A Claude Code session or a Paseo agent whose working directory is above the project root, for example a session in the directory of all the projects of the user. It does not mark the project, also when it works in it.
- The check of the Paseo script does not authenticate the modules that Node loads. A module that a person or a process with the rights of the user replaces can make the listing say that no agent runs.
- A Claude Code folder whose name a later version of Claude Code encodes or cuts in a different way. Promotion evidence must confirm the encoding on each supported version of Claude Code.

A quiet project is a preference, not proof that the data is not used. The other predicates, the use check, and the fresh check before each step still apply.

**Busy markers.** `[cleanup.projects].busy_markers` is a list of at most 8 relative file paths (no `..`, no absolute path, no duplicate). A project whose root holds a regular file that is not empty at such a path, reached with no symbolic link, has the activity state `busy` with the reason `busy_marker`, after the check of a running agent. The check runs at discovery and at inspection; the check before each eviction step does not read the markers in this build.

**Paseo hint.** When the Paseo source is off (`paseo_agents = false`) and a Paseo executable that passes the trust rule exists (the configured `paseo_executable` or a fixed candidate), `doctor` and the inspection of `project.dependency-directory` print one line with the key `paseo_agents` that tells the user how to turn the source on. The default of the key does not change.

## 7. Accounting and budgets

Each candidate carries separate measurements:

| Measurement | Meaning |
| --- | --- |
| Logical bytes | File content length under the stated counting convention |
| Allocated bytes | Reported storage allocation under the stated filesystem convention |
| Estimated reclaimable bytes | Qualified prediction, including confidence and known retention effects |
| `work_bytes` | Conservative admission charge for the bounded candidate |
| Entries and units | Traversal/action counts, including zero-byte objects |
| Observed capacity delta | Post-action change in the relevant capacity domain |
| Trash bytes | Content moved to Trash, separately reported from capacity recovery |

`work_bytes` is a policy accounting unit, not a claim about physical I/O or exactly reclaimed storage. For a supported ordinary file, a rule may use the checked maximum of logical and allocated bytes. For a fixed set, use a checked sum under its documented deduplication rules, with entry-count and time limits alongside it.

A preflight stat does not prove the object cannot grow. The namespace/activity protocol must justify the bound through dispatch; otherwise automatic execution is unavailable. Sparse files, compression, clones, hard links, and directories need explicit treatment. Conservative overcharging is acceptable; silently charging unknown work as zero is not.

The effective limit is the minimum remaining batch, pass, per-rule, incident, grant, and executor ceiling. Reserve a candidate's full indivisible charge before dispatch. Skip a candidate that cannot fit; do not silently raise a limit or split a consistency unit.

A producer command that can discover additional targets after planning has no fixed-set bound merely because its current cache was measured. Such a command cannot implement unattended cleanup under a smaller advertised limit.

An owner operation (section 9) charges its measured scope: the allocated bytes of the scope root and of each entry below it, each object counted one time, and the number of the entries below the root, with the root as one more item. The command can remove more than that charge, because data can appear in the scope after the measurement, and the charge is not a claim about what the command removes. The executor measures the scope again before the command and refuses a scope that is larger than the charge (`target_grew`). An automatic owner operation is admissible only when its declaration states the bound `within_scope` (the command changes only data below the scope root) and the measurement after the command verifies that the scope did not grow above the measurement before it; a declaration with the bound `unbounded` is manual only.

Unknown or unbounded charge blocks unattended mutation. Bounded discovery may continue later under ordinary resource conditions. An emergency must not trigger a deep rescan or whole-cache verification simply to make a candidate fit.

A discovery that examines only the known candidates of an earlier discovery, as in a resource emergency, measures no tree again. It uses the earlier measurement as the charge of a unit only when the unit directory has the same identity, owner, link count, and times, and when the measurement is not older than the measurement expiry of the rule declaration. That expiry is separate from the evidence expiry of the activity protocol: process evidence changes in seconds, and the expiry of a measurement bounds how much a unit can have grown since its measurement. A measurement that is older than the expiry, that has a time after the time now, or whose age the clock cannot give (no wall-clock time) gives no charge: predicate 8 is `unknown`, the reason is `measurement_expired` in the category unknown work charge, and the unit is not a candidate. A unit that changed has the reason `measurement_stale`. Neither case starts a new measurement. The two rules of this build declare an expiry of ten minutes; that value is a first value of a `proposed` rule.

## 8. Overlap and deduplication

Catalogs may attribute one object to several rules or expose nested candidate roots. Resolve conflicts before admission:

- Associate a candidate with one execution rule revision.
- Reject ambiguous competing ownership instead of selecting the most permissive rule.
- Do not schedule a parent and descendant as separate deletions.
- Apply all relevant exclusions before choosing a disjoint candidate set.
- Use file/volume identity to detect repeated objects where supported.
- Skip hard-linked objects for automatic deletion unless the layout of the rule has the `confined` hard-link policy, with its link-accounting and confinement contract (section 6, "Hard links in a unit"). The plan builder applies the same exclusion to the `evict` mode: for a rule that skips hard-linked objects, an entry that is not a directory is in the plan only when its link count is known and is one. An entry with more than one name is left out as a rule exclusion, and an entry with an unknown link count is left out because that fact is not known. A directory is not examined: its link count is the number of its subdirectories.
- Never sum available capacity independently for volumes sharing the same APFS capacity domain.

Deduplicated reporting is not permission to remove every link. Removing one directory entry does not necessarily free its object's blocks. Apple describes delayed reclamation for still-open files in [unlink semantics][unlink]; APFS also supports volumes sharing container space, as described in [Disk Utility guidance][apfs].

The final capacity sample is an observed delta during concurrent system activity. Keep it separate from estimates and do not attribute all changes to Svalnir.

## 9. Modes and execution methods

### Manual Trash

Where supported, a manual removal defaults to Trash with its destination and outcome reported. A failed move does not fall back to permanent deletion. Cross-volume movement, copying, or unavailable Trash support may require different resource bounds; do not conceal those differences.

Moving data into Trash or same-volume quarantine does not satisfy the disk guard's reclamation goal. Automatic cleanup never interprets a grant as permission to empty the user's entire Trash.

### Manual rule-based eviction

A user can select a rule's candidates for permanent eviction through a plan (`EvictRegenerableData` with manual authorization). The rule revision must be in the "Manual action validated" state for this mode and layout. The plan-bound approval presents permanent deletion and the rebuild consequences. The rule's mandatory exclusions, eligibility predicates, finite bounds, and durable recording apply unchanged. This mode does not need a standing automatic grant, does not create one, and does not spend or reset automatic incident budgets.

### Automatic permanent eviction

Only a rule revision in the "Automatic eviction validated" state, with standing authorization, may permanently evict eligible candidates without a prompt. Permanent removal requires durable intent and consumed-dispatch recording under the action contract. The critical-memory volatile-journal exception never applies to filesystem cleanup.

Cancellation, policy changes, pressure recovery, or invalid evidence stop subsequent dispatch. Completed effects remain recorded. Partial failure is not rolled back by pretending the original data can always be reconstructed.

### Producer-supported operations

An owner-provided cleanup operation may preserve internal consistency better than deleting undocumented files. It still needs verified scope, bounds, activity handling, and outcome semantics.

Do not run an apparently diagnostic command before determining whether it mutates. For example, npm documents that `npm cache verify` performs garbage collection as well as integrity checks. It therefore cannot run inside a read-only scan or preview. [npm documentation][npm-cache]

If a future adapter invokes a producer tool, it must verify the executable and loaded implementation, use fixed structured arguments, constrain configuration and environment, and avoid project hooks or command substitution. An interpreter's identity alone does not authenticate user-writable scripts it loads. Never run such tools as a general privileged helper command.

Stopping a tool after a deadline does not undo its deletions or prove that child work ended. Reconcile its effects and retain a conflict lease until the supported protocol establishes completion. A command whose effect Svalnir cannot bound to the measured scope has the bound `unbounded`. Owner decision of 2026-11-22 (parity with the producer commands of Plonge): such a command is permitted only in a manual plan, which the user approves with its bound, its expected effect statement, and its consequence; it is never automatic. It satisfies each other finite action contract of an in-app invocation: a fixed command, a deadline, a lease of the scope root, durable recording, and the measurement after the command.

The action path of an in-app invocation is the action class `RunOwnerOperation` ([ACTION_CONTRACTS.md](ACTION_CONTRACTS.md) sections 3 and 7). It is a separate class and not a method of `EvictRegenerableData`: an eviction removes bounded units that the executor enumerates and compares one at a time, and a producer command selects its own data and can find data that appeared after the plan. The rules of the subsection "Rules with an owner operation" use it (owner decision of 2026-11-22: a rule is made ready for promotion in code, and its layouts stay `proposed` until a host promotion record exists). Only a test build runs a command, with a test script in place of the producer.

A rule with an owner operation has the deletion method `producer_operation`, and an owner-operation declaration beside its rule declaration (`svalnir_core::rule::owner`). The declaration has:

- The rule revision that it belongs to.
- The executable: a list of fixed paths, each absolute or below the home directory, that the plan builder examines in sequence. No path comes from `PATH`, from user input, or from configuration text. The builder binds the first path that is a regular file whose owner is root or the user, whose mode and each of whose directories above it permit no write by the group or by others, and it records the identity, the change and modification times, the size, and the digest of the file in the plan. Owner decision D2 of 2026-11-22: an executable that the user owns is permitted, as other cleanup tools of the platform permit it, with the checks of this list.
- The interpreters: a list of fixed paths of the same form, each with the one interpreter argument that the `#!` line must have (or none). When the executable is a script with a `#!` line, the builder binds the interpreter and the script separately, each with its path, device and inode, change and modification times, size, owner, mode, and digest. The interpreter of the `#!` line must be the canonical form of an interpreter location, and the argument of the line must be the declared argument of that location; for `#!/usr/bin/env NAME`, the builder takes the interpreter location with no argument whose file name is `NAME`, so `env` never searches `PATH`. A plan with a different interpreter argument is refused at admission, and the executor reads the `#!` line again before the start. The executor starts the interpreter directly with the interpreter argument of the `#!` line and the script path. An interpreter must be a Mach-O file.
- One command for each kind that the rule supports: `prune` or `clear`. A command is a fixed argument vector whose parts are literal text or a typed parameter that the declaration names (the scope root, the home directory, or the last component of the scope root, `ROOT_NAME`), a bound (`within_scope` or `unbounded`), and an expected effect statement.
- A fixed environment of literal values and typed parameters, and a deadline of the command of at most one hour. A name that changes the loading of code is refused in a declaration and in a binding: `DYLD_*`, `LD_*`, `NODE_OPTIONS`, `BASH_ENV`, `ENV`, `PYTHON*`, `RUBYOPT`, and `PERL5OPT`.

The registry gives the declaration of a rule revision (`RuleRegistry::owner_operation`). The coordinator makes the command again from it at admission and refuses a plan whose binding differs (`owner_binding_mismatch`, [ACTION_CONTRACTS.md](ACTION_CONTRACTS.md) section 7).

The kind `prune` asks the producer to remove the data that it does not use. The kind `clear` removes the cache data of the producer, also data that a project can use now, so that the next build downloads or makes it again. A `clear` plan is manual only: the consent of the user is the manual approval of the plan digest, which covers the kind; the flag `clear_opt_in` of the binding is a redundancy check that only a manual plan can have. An automatic plan with the kind `clear` is refused when it is sealed and again at admission (owner decision of 2026-11-22). A `prune` plan is manual, or automatic only when the declaration states the bound `within_scope` (section 7).

An owner operation uses the rule modes of an eviction: a manual plan needs `manual_eviction` and an automatic plan needs `automatic_eviction` for the layout that the plan binds (section 2). In this build each layout is `proposed`, so only a test build with a fixture lifecycle state can run an owner operation. No guard grant of this build covers the class `RunOwnerOperation`, so no automatic plan of the class is admitted.

The executable binding of the plan is evidence of the files that the builder examined. The executor compares them again as the last check before the start, and it compares the main text of the suspended process with the bound Mach-O file before it lets the process run ([ACTION_CONTRACTS.md](ACTION_CONTRACTS.md) section 7). A script is read by its interpreter after the start, so a process of the user that can write to a user-owned script can replace its content between the comparison and the read; a library that the command loads and a configuration file of the producer (for example `~/.npmrc`) are not covered. Each is a residual risk that a promotion record of a rule examines ([THREAT_MODEL.md](THREAT_MODEL.md) T-09). The command is its own responsible process (owner decision D1 of 2026-11-22), so it gets no privacy (TCC) permission that the user gave to Svalnir. This build reads no code-signing identity; the field of the binding is `null`.

### Rules with an owner operation

Thirteen rules have an owner operation (`svalnir_agent::rules::producers`). Six are rules of section 10 in a new revision `r2`: `uv.cache`, `pnpm.content-store`, `go.build-cache`, `yarn.cache`, `homebrew.cleanup`, and `simulator.devices`. The declaration of the revision adds the layout of the scope root and the mode `manual_eviction`; the inspection of the units of revision `r1` is unchanged, and the registry has one revision of each identity. The other seven have their own declaration: `mise.cache`, `go.module-cache`, `npm.content-cache`, `pip.cache`, and `ccache.cache` and `conda.packages` (backlog task `RULE-23`) in revision `r1`, and `mise.installs` in revision `r3`: revision `r2` refuses the guard when the target of a tracked link of mise is not on a local filesystem or its locality is not known, and revision `r3` names the scope root in `MISE_INSTALLS_DIR` and accepts a configured location. Each rule has one command, one layout for the scope root as a whole, the modes `inspection` and `manual_eviction`, and no automatic mode. The exception is `simulator.devices`: it has a second command of the kind `clear` on one selected child of the scope root (one device directory), whose scope root is that child and whose layout is the layout of the child (section 12, `simulator.devices`). Each layout is `proposed`. A test build with a fixture lifecycle state gives the layout of the scope root at most `manual_action_validated`. The `evict` mode does not use that layout.

`clean plan --mode owner --rule RULE_ID` makes the plan, and `clean inspect --rule RULE_ID` shows the resolved executable, the scope root, the measured size, the kind, and the exact command ([INTERFACES.md](INTERFACES.md) section 4). A rule of the kind `clear` needs `--include-clear`.

**Scope root.** The root comes from the configuration files of the producer as text (section 4, as for the cache rules), or it is the documented default below the home directory. No rule runs a query of the producer to find its root. The queries of Plonge (`mise cache path`, `uv cache dir`, `pnpm store path`, `go env GOCACHE`, `go env GOMODCACHE`, `brew --cache`, `npm config get cache`, `yarn cache dir`, `pip cache dir`) are not run, for each tool, for three reasons:

- A query is a command of the producer and runs the same code as the command. The binding does not cover all of that code: `brew --cache` starts Ruby, a query of a Node.js tool loads its modules, and a Corepack shim can download a package manager.
- A query reads the environment of the agent or of the client, which is not the environment of the shell of the user.
- No producer of this list documents that its query changes no data, and the rule of this section is that a diagnostic command does not run before that is known.

A configured location (section 4) is the scope root of a rule in place of the root of this paragraph, with the same checks, a Git work tree check, and the same marker. In place of a query, the command names the root to the producer, in an argument or in the fixed environment. Thus the producer acts on the root that the plan measured, also when the user configured another location in a file that Svalnir does not read. For `mise.installs` (revision `r3`), the root is the default installs directory of mise or a configured location, and the command names it in `MISE_INSTALLS_DIR`. For `conda.packages` (owner decision of 2026-12-05), the root is the first entry of the sequence `pkgs_dirs` of `~/.condarc`, or a configured location; the rule has no default root, so with neither the inspection reports no path and no plan is made. The sequence can have the block form (`pkgs_dirs:` and one `- PATH` line for each entry) or the flow form (`pkgs_dirs: [PATH, PATH]`); a scalar value is refused. conda also reads other configuration files (for example `~/.conda/.condarc`, `~/.config/conda/.condarc`, and the `.condarc` of its base environment), which Svalnir does not read; the command names the root in `CONDA_PKGS_DIRS`, which has priority over each configuration file. For `go.module-cache`, when the `env` file of Go sets no `GOMODCACHE` and sets `GOPATH`, the root is `pkg/mod` below the first path of the `GOPATH` list, as Go makes it; else it is `~/go/pkg/mod`. The root must pass the checks of the root of a cache rule (sections 4 and 5): no hard protection, no overlap with an exclusion of the rule or of the user, a local directory of the user with no symbolic link from `/`, not the home directory or a directory above it, and not in a project.

**Marker.** A command of a producer can remove more than the producer data: `uv cache prune` removes each top-level entry of the cache directory that is not a cache bucket, `yarn cache clean` removes the content of the cache folder, and `go clean -modcache` removes the whole directory. A configuration value with a typing error (for example `~/code`) would thus empty a directory of the user. So the scope root must have the marker of its producer, at the plan, at admission, and immediately before the step; with no marker, the plan is refused and the step is skipped with `owner_scope_unmarked`. The markers are:

| Rule | Marker below the scope root |
| --- | --- |
| `uv.cache` | The file `CACHEDIR.TAG`, which starts with `Signature: 8a477f597d28d172789f06886806bc55` |
| `go.build-cache` | The file `README`, which starts with the text that Go writes: `This directory holds cached build artifacts from the Go build system.` |
| `go.module-cache` | The directory `cache/download` |
| `yarn.cache` | The directory `v6` of Yarn 1 |
| `pnpm.content-store` | The directory `v10/files` or `v3/files` |
| `npm.content-cache` | The directory `_cacache` |
| `homebrew.cleanup` | The directory `downloads` |
| `pip.cache` | The directory `http-v2`, `http`, or `wheels` |
| `conda.packages` | The file `urls.txt`, which conda writes in each package cache directory |
| `ccache.cache` | One of the directories `0` to `9` and `a` to `f`, the first level of the hashed layout of ccache. ccache writes such a directory for its first cached file, so an empty cache has no marker. No host run confirmed the layout; a promotion record examines it |
| `mise.installs` | The file `.mise-installs.toml`, which mise writes in its installs directory. mise does not document it; a promotion record examines it |
| `simulator.devices` | The file `device_set.plist`; for the command on one device, the file `device.plist` in the device directory and `device_set.plist` in the directory above it |
| `mise.cache` | The entry `.auto_prune` in the root, a directory or a regular file. mise writes it for its prune interval, and mise documents no other marker of its cache directory. Observed on one host as an empty directory; no host run confirmed the file form, which the rule also accepts. A symbolic link of that name is no marker. A promotion record examines it |

**Executable.** The first declared location that passes the checks of this section. A shim of mise is not a location: it is a link to the mise executable, which selects the tool from the name of the call. The installed version of a tool of mise is the link `latest` of the installs directory of mise, which mise makes; Svalnir reads no configuration of mise for it. The `latest` installs that the rules use are `node` (the interpreter of each Node.js script, and the file `lib/node_modules/npm/bin/npm-cli.js` as `npm`), `pnpm`, `yarn`, `go`, and `uv`. The `uv` install unpacks its archive into a directory of the platform, so its locations are `latest/uv-aarch64-apple-darwin/uv` and `latest/uv-x86_64-apple-darwin/uv`. Each file has every check of a declared location (owner, modes of each directory above it, digest, and for a script the declared interpreter). Not locations: a shim of mise or of Volta (it selects the tool from the name of the call), `bin/npm` of a Node.js of mise (a Bash wrapper that finds `mise` and `npm` through `PATH`), and `bin/pip3` of a Python of mise (a `#!/bin/sh` trampoline that starts a `python3` that the binding does not have, so a bound `/bin/sh` would start unbound code). The installs of nvm, asdf, fnm, and pyenv have no stable link to the current version, so they are not locations.

**Activity.** A process of the user whose executable file name is in the list of the rule makes the producer active, and the coordinator then starts no command (`producer_active`). An inventory that is not complete gives `producer_activity_unknown`, and no command starts. A script producer runs as its interpreter, so the list has the interpreter, and each process of that interpreter inhibits the command.

**Measurement.** The executor measures the whole scope root before and after the command. For a `prune` command and for a command that removes a part of the root, the measured size is that of the whole cache, and the plan and the inspection say so (`whole_cache`). The plan has no estimate of reclaimed bytes.

**Deadline.** Each command has a deadline of at most five minutes. Admission refuses a command whose deadline is longer than the time that the plan has left (`owner_deadline_beyond_plan`), so with the default `manual_plan_ttl` of ten minutes, a plan is applied within five minutes of its creation.

| Rule | Revision | Kind | Bound | Executable (interpreter) | Arguments | Fixed environment beside `HOME` and `PATH` | Root | Producer processes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `mise.cache` | `r1` | `prune` | `unbounded` | `~/.local/bin/mise`, `/opt/homebrew/bin/mise`, `/usr/local/bin/mise`, `~/.cargo/bin/mise` | `cache prune` | `MISE_CACHE_DIR`=root | Default `~/Library/Caches/mise`, with the marker `.auto_prune` | `mise` |
| `mise.installs` | `r3` | `prune` | `unbounded` | As `mise.cache` | `prune --tools --yes` | `MISE_INSTALLS_DIR`=root | Default `~/.local/share/mise/installs` | `mise` |
| `uv.cache` | `r2` | `prune` | `within_scope` | `~/.local/bin/uv`, `/opt/homebrew/bin/uv`, `/usr/local/bin/uv`, `~/.cargo/bin/uv`, the `latest` uv of mise | `cache prune --no-config --cache-dir ROOT` | `UV_NO_PROGRESS=1` | `cache-dir` of `~/.config/uv/uv.toml`, else `~/.cache/uv` | `uv`, `uvx` |
| `pnpm.content-store` | `r2` | `prune` | `unbounded` | `~/Library/pnpm/pnpm`, `/opt/homebrew/bin/pnpm`, `/usr/local/bin/pnpm`, the `latest` pnpm of mise (`node`) | `store prune --store-dir ROOT` | `CI=true`, `COREPACK_ENABLE_NETWORK=0` | `store-dir` of the `rc` file of pnpm or of `~/.npmrc`, else `~/Library/pnpm/store` | `pnpm`, `node` |
| `go.build-cache` | `r2` | `clear` | `unbounded` | `/opt/homebrew/bin/go`, `/usr/local/go/bin/go`, `/usr/local/bin/go`, the `latest` Go of mise | `clean -cache` | `GOCACHE`=root, `GOENV=off`, `GOTOOLCHAIN=local` | `GOCACHE` of the `env` file of Go, else `~/Library/Caches/go-build` | `go` |
| `go.module-cache` | `r1` | `clear` | `unbounded` | As `go.build-cache` | `clean -modcache` | `GOMODCACHE`=root, `GOENV=off`, `GOTOOLCHAIN=local` | `GOMODCACHE` of the `env` file of Go, else `pkg/mod` below the first path of its `GOPATH`, else `~/go/pkg/mod`; it never overlaps `src` or `bin` of `GOPATH` | `go` |
| `homebrew.cleanup` | `r2` | `clear` | `unbounded` | `/opt/homebrew/bin/brew`, `/usr/local/bin/brew` (`/bin/bash` with the argument `-pu`) | `cleanup --prune=all` | `HOMEBREW_CACHE`=root, `HOMEBREW_NO_AUTO_UPDATE=1`, `HOMEBREW_NO_INSTALL_CLEANUP=1`, `HOMEBREW_NO_AUTOREMOVE=1`, `HOMEBREW_NO_ANALYTICS=1`, `HOMEBREW_NO_ENV_HINTS=1` | `HOMEBREW_CACHE` of `brew.env`, else `~/Library/Caches/Homebrew` | `brew`, `ruby` |
| `npm.content-cache` | `r1` | `clear` | `unbounded` | `/opt/homebrew/bin/npm`, `/usr/local/bin/npm`, the `npm-cli.js` of the `latest` Node.js of mise (`node`) | `cache clean --force --cache ROOT` | `CI=true`, `NPM_CONFIG_UPDATE_NOTIFIER=false` | `cache` of `~/.npmrc`, else `~/.npm` | `npm`, `npx`, `node` |
| `yarn.cache` | `r2` | `clear` | `unbounded` | `/opt/homebrew/bin/yarn`, `/usr/local/bin/yarn`, the `latest` Yarn of mise (`node`) | `cache clean --cache-folder ROOT` | `CI=true`, `COREPACK_ENABLE_NETWORK=0` | `cache-folder` of `~/.yarnrc`, else `~/Library/Caches/Yarn` | `yarn`, `node` |
| `pip.cache` | `r1` | `clear` | `unbounded` | `/opt/homebrew/bin/pip3`, `/usr/local/bin/pip3` (`python3`) | `cache purge --isolated --no-input --disable-pip-version-check --cache-dir ROOT` | None | Default `~/Library/Caches/pip` | `pip*`, `python*`, `Python` |
| `ccache.cache` | `r1` | `clear` | `unbounded` | `/opt/homebrew/bin/ccache`, `/usr/local/bin/ccache` | `--clear` | `CCACHE_DIR`=root | Default `~/Library/Caches/ccache`; a legacy `~/.ccache` and the key `cache_dir` of a configuration file are not read | `ccache` |
| `conda.packages` | `r1` | `prune` | `unbounded` | `~/miniforge3/bin/conda`, `~/miniconda3/bin/conda`, `~/anaconda3/bin/conda`, `/opt/homebrew/Caskroom/miniforge/base/bin/conda`, `/opt/homebrew/Caskroom/miniconda/base/bin/conda` (the `python` of the same base) | `clean --packages --tarballs --yes` | `CONDA_PKGS_DIRS`=root | The first entry of `pkgs_dirs` of `~/.condarc`, or a configured location; no default | `conda`, `mamba`, `python*`, `Python` |
| `simulator.devices` | `r2` | `prune` | `unbounded` | `/usr/bin/xcrun` | `simctl delete unavailable` | None | Default `~/Library/Developer/CoreSimulator/Devices` | `simctl` |
| `simulator.devices` | `r2` | `clear` | `unbounded` | `/usr/bin/xcrun` | `simctl delete ROOT_NAME` | None | One device directory `UDID` of that root, which the user selects, with the state shut down | `simctl` |

The `PATH` of each command is `/usr/bin:/bin:/usr/sbin:/sbin`. A Node.js script (`#!/usr/bin/env node`) takes the first of `/opt/homebrew/bin/node`, `/usr/local/bin/node`, and the `latest` Node.js of mise; a pip script takes the interpreter of its `#!` line when it is the canonical form of `/opt/homebrew/bin/python3` or `/usr/local/bin/python3`. The npm of a Node.js of mise is a `#!/usr/bin/env bash` wrapper, and the pip of a Python of mise is a `#!/bin/sh` trampoline; neither interpreter is declared, so they are not locations. `/usr/bin/python3` is not a location: it can start the installer of the command line tools. The `pip.conf` file is not read: its keys are in sections, and `--isolated` makes pip read no configuration file and no `PIP_` variable.

The bounds of the review:

- `uv.cache` is `within_scope`: the command names the cache directory, reads no configuration file, and `uv cache prune` removes only entries of that directory. Those entries include the cached environments of uv (for example of `uv run --with` and `uvx`), and a `.venv` link of a project can refer to one; the project then needs a new `uv sync`. It is the one bound of an automatic plan in this build, and this build makes no automatic plan of an owner operation.
- `mise.cache` and `mise.installs`: mise can load the configuration files of the working directory and write its state directory.
- `pnpm.content-store`: pnpm can write its state and metadata caches outside the store, and a Corepack shim can start another pnpm.
- `go.build-cache` and `go.module-cache`: Go can write its telemetry data and its configuration directory.
- `homebrew.cleanup`: the measured root is the Homebrew cache only. `brew cleanup --prune=all` removes each file of that cache, and outside it also removes the old versions of each formula of the Cellar and of each cask of the Caskroom that is not pinned, old versions of the portable Ruby of Homebrew, the compiled Python files of the `site-packages` directories of the prefix, old logs and lock files, and the broken symbolic links and empty directories of the prefix. The Cellar and the prefix are outside the measured root, so the executor cannot measure that effect. `HOMEBREW_NO_AUTOREMOVE=1` stops the removal of the dependencies that no formula needs. The bound interpreter is `/bin/bash`; the script starts a Ruby interpreter and Ruby code that the binding does not have, and the comparison of the main text of the started process is for `/bin/bash` only. The rule is thus manual only: a `clear` command with the bound `unbounded`.
- `npm.content-cache`, `yarn.cache`, and `pip.cache`: the producer loads the configuration files of the user (except pip with `--isolated`), and the interpreter loads modules of the producer that the binding does not have.
- `conda.packages`: conda reads its configuration files, and the interpreter loads modules of conda that the binding does not have. `--packages` removes each extracted package that no environment uses; conda checks only the environments that `conda info --envs` lists, so an environment that conda does not list and that links a package with a symbolic link (not the default hard link) can break. `--tarballs` removes each downloaded archive. The source check of 2026-12-05 read conda commit `aab44556479b` (`conda/cli/main_clean.py`: the options `--packages`, `--tarballs`, and `--yes`; `conda/base/constants.py`: the search path of the configuration files).
- `ccache.cache`: ccache reads its configuration files, and a configuration file can name a temporary directory outside the cache. `CCACHE_DIR` has priority over each configuration file, and `--clear` removes each cached file and keeps the configuration file of the cache.

The guard of `homebrew.cleanup`: Homebrew reads `/etc/homebrew/brew.env` and `PREFIX/etc/homebrew/brew.env` for `/opt/homebrew` and `/usr/local`, and a value there can take priority over the fixed environment (`HOMEBREW_SYSTEM_ENV_TAKES_PRIORITY`). When one of these files sets `HOMEBREW_CACHE`, `HOMEBREW_SYSTEM_ENV_TAKES_PRIORITY`, `HOMEBREW_NO_INSTALL_CLEANUP`, `HOMEBREW_NO_AUTOREMOVE`, `HOMEBREW_AUTOREMOVE`, `HOMEBREW_NO_AUTO_UPDATE`, or `HOMEBREW_CLEANUP_MAX_AGE_DAYS`, or exists and cannot be read, the plan is refused with `homebrew_env_overrides`. The user file `~/.homebrew/brew.env` has the same guard (the Homebrew manual gives it precedence over the system files and the prefix files, and the fixed environment of the command has `HOME` and no `XDG_CONFIG_HOME`, so it is the one user file that applies): it is read with no symbolic link followed and at most 64 KiB, and a link, a file that is not regular, a file that is too large, a file that cannot be read, or a file that sets one of these keys other than `HOMEBREW_CACHE` is refused with `homebrew_env_overrides`. `HOMEBREW_CACHE` of the user file is no refusal: the root of the rule is read from this same file, and the command names that root in its own `HOMEBREW_CACHE`. The manual does not state whether a variable of the process environment takes precedence over the files, so the guard assumes that a file can.

The guard of `mise.installs`: `mise prune --tools` removes each tool version that no tracked configuration file names, so a tracked file that mise cannot load protects no version. Plonge checks this with `mise prune --tools --dry-run`. Svalnir reads the tracked-configs directory of mise (`~/.local/state/mise/tracked-configs`): it must be a directory of the user with at most 1024 entries, each a symbolic link, and the target of each link must be a readable regular file of at most 1 MiB, and a TOML file must parse. A target that is absent passes only when the directory of the target exists and the target is not below a directory of `/Volumes` that is not a mount point: mise leaves out the file of a removed project, but a project on a volume that is not mounted is not removed. The guard runs on the coordinator thread, so it makes no call that can wait on a remote filesystem or on a pipe. Before a `stat` or an `open` of a target, the guard checks the locality of the target with the mount table, as for a root (section 4): a target on a filesystem that is not local refuses the guard (`tracked_config_not_local`), and so does a target with an unknown locality (`tracked_config_locality_unknown`) and a target with a symbolic link in a directory of its path (`tracked_config_link_in_path`). The guard reads the mount table only when a link exists, and a mount table that cannot be read then refuses the guard (`tracked_config_mount_table_unavailable`). The guard opens the file with no link followed and no blocking (`O_NOFOLLOW`, `O_NONBLOCK`) and with no change of the controlling terminal (`O_NOCTTY`), and the open file must be a regular file. Else the plan is refused (`owner_guard_refused`) with the reason and the path. The guards run at the plan, at admission, and immediately before the step, because a plan is valid for up to ten minutes. The guard does not know the trust state of a file or the schema of mise, so it is weaker than the check of Plonge; a promotion record examines this residual risk.

Not in this build: `bun.cache`, because its prune command needs Bun 1.4.4 or later and Svalnir reads no version without a run of `bun`, and `bun pm cache rm` also removes the global link store; and an owner operation for the global cache of Yarn 2 and later, because the global cache is the cache folder only with `enableGlobalCache`, which Svalnir does not read. With Yarn 2 and later, the command of `yarn.cache` ends with an error and removes nothing. The clear rule `yarn.berry-cache` (section 12) covers that cache for a manual eviction.

## 10. Proposed registry

Every entry is currently **proposed**. The first two entries have a discovery in `svalnir-agent`. `project.dependency-directory` has a declaration with the inspection mode and the manual eviction, and no automatic mode, with an inspection and a discovery for a manual eviction in `svalnir-agent` (`rules::projects`, section 12), with the layout catalog of section 12 and the layouts of the configuration. Its layouts are `proposed`, so the `evict` mode refuses it in a released build; a test build with a fixture lifecycle state gives it at most `manual_action_validated`. `cargo.build-output` is retired: the layout `cargo-target` of `project.dependency-directory` takes its place, and its identity stays reserved. `simulator.devices`, `container.build-cache`, and `homebrew.cleanup` have the same status (`rules::owner_tools`): their inspection attributes the data from the documented on-disk layout and gives the command of the owner tool. Revision `r2` of `simulator.devices` has two owner operations (`xcrun simctl delete unavailable` and `xcrun simctl delete UDID`, section 9 and section 12); this build runs no other command of `simctl`. Revision `r2` of `container.build-cache` adds the usage report of the engine, one fixed read query of `docker` (section 12). Revision `r2` of `homebrew.cleanup` has the owner operation `brew cleanup --prune=all` (section 9, "Rules with an owner operation"). `git.linked-worktree` has a declaration with the inspection mode and, in revision `r2`, the manual Trash mode, with an inspection in `svalnir-agent` (`rules::worktrees`, section 12) that reports the work of each linked worktree and a manual removal plan of one worktree through the Trash (section 12). The six entries from `pnpm.content-store` to `cocoapods.cache` have a declaration with the inspection mode only and an inspection in `svalnir-agent` (`rules::caches`): it reports the resolved root (section 4), the measured size of each unit, and the owner workflow of section 12, and it gives no candidate. The reclaim figure of a unit is its private allocated bytes when the volume reports the private size of each counted file ([RESOURCE_MODEL.md](RESOURCE_MODEL.md) section 8). Otherwise, for `pnpm.content-store` and `uv.cache` the inspection gives no reclaim figure, and for the other four the figure is the allocated size, which is not exclusive storage. A layout of the units of these six rules stays `proposed` also in a test build with a fixture lifecycle state, so the `evict` mode refuses each of them. `pnpm.content-store`, `yarn.cache`, `go.build-cache`, and `uv.cache` have a revision `r2` with an owner operation, and `mise.cache`, `mise.installs`, `go.module-cache`, `npm.content-cache`, and `pip.cache` have only an owner operation (section 9). The other entries have no implementation. The “Initial development target” column is implementation priority, not present eligibility or a shipped default.

| Rule ID | Intended unit | Initial development target |
| --- | --- | --- |
| `svalnir.expired-temporary` | One Svalnir-created disposable item or sealed generation | Automatic eviction after gates |
| `xcode.inactive-derived-data` | A reviewed generated subset for one identified project/layout | Automatic eviction after gates |
| `npm.content-cache` | Precisely scoped package-cache entries or an explicitly selected owner operation | Manual owner operation (`clear`) |
| `pip.cache` | Verified producer cache scope or selected supported entries | Manual owner operation (`clear`) |
| `ccache.cache` | The verified cache directory of ccache as a whole | Manual owner operation (`clear`) |
| `conda.packages` | The verified package cache directory of conda as a whole | Manual owner operation (`prune`) |
| `cargo.build-output` | Retired and reserved: the layout `cargo-target` of `project.dependency-directory` | None |
| `gradle.cache-inventory` | Attributed cache families and owner-retention information | Inspection and recommendations |
| `pnpm.content-store` | The content-addressed store of one resolved store path, through the owner operation | Inspection and manual workflow first |
| `yarn.cache` | The resolved global cache of one Yarn installation | Inspection and manual workflow first |
| `go.build-cache` | The resolved `GOCACHE` directory of one Go installation | Inspection and manual workflow first |
| `uv.cache` | The resolved cache directory of one uv installation, through the owner operation | Inspection and manual workflow first |
| `homebrew.download-cache` | The downloads of the resolved Homebrew cache | Inspection and manual workflow first |
| `cocoapods.cache` | The resolved download cache of one CocoaPods installation | Inspection and manual workflow first |
| `mise.cache` | The resolved cache directory of mise, through the owner operation | Manual owner operation (`prune`) |
| `mise.installs` | The installed tool versions of mise that no tracked configuration names, through the owner operation | Manual owner operation (`prune`) with the guard of section 9 |
| `go.module-cache` | The resolved `GOMODCACHE` directory of one Go installation, through the owner operation | Manual owner operation (`clear`) |
| `project.dependency-directory` | One generated directory of one identified project below a directory that the user names, in a layout of the catalog of section 12 or of the configuration | Inspection, then manual selection; never automatic in Milestone 4, and never automatic for a user-configured layout |
| `simulator.devices` | One simulator device or runtime, through the owner tool | Inspection and manual owner workflow |
| `container.build-cache` | The build cache that the container engine reports, through the owner tool | Inspection and manual owner workflow |
| `homebrew.cleanup` | The old kegs of the formulae of one Homebrew prefix, through the owner tool | Inspection and manual owner workflow |
| `git.linked-worktree` | One linked worktree of one identified repository below a directory that the user names | Inspection, and a manual removal through the Trash (section 12, revision r2; in code for the CLI, not validated on a host). Never automatic |
| `application.cache-inventory` | One child of `~/Library/Caches` or the cache directory of one sandbox container, with its owner evidence | Inspection only; no removal mode |
| `cargo.registry-cache` | Clear rule: one registry directory of `~/.cargo/registry/cache` or `src` | Inspection and manual eviction with consent; never automatic |
| `gradle.caches` | Clear rule: one child of `~/.gradle/caches` | Inspection and manual eviction with consent; never automatic |
| `maven.repository` | Clear rule: one artifact directory of the local repository with no local install | Inspection and manual eviction with consent; never automatic |
| `rubygems.cache` | Clear rule: one `.gem` file of the cache of one gem directory | Inspection and manual eviction with consent; never automatic |
| `deno.remote` | Clear rule: one child of the remote-module cache of Deno | Inspection and manual eviction with consent; never automatic |
| `deno.npm` | Clear rule: one registry directory of the npm cache of Deno | Inspection and manual eviction with consent; never automatic |
| `deno.gen` | Clear rule: one child of the emitted-code cache of Deno | Inspection and manual eviction with consent; never automatic |
| `nuget.packages` | Clear rule: one package directory of the global packages of NuGet | Inspection and manual eviction with consent; never automatic |
| `nuget.http-cache` | Clear rule: one child of the HTTP cache of NuGet | Inspection and manual eviction with consent; never automatic |
| `swiftpm.cache` | Clear rule: one child of the shared cache of Swift Package Manager | Inspection and manual eviction with consent; never automatic |
| `zig.global-cache` | Clear rule: one child of the global cache of Zig | Inspection and manual eviction with consent; never automatic |
| `hex.packages` | Clear rule: one repository directory of the package cache of Hex | Inspection and manual eviction with consent; never automatic |
| `rebar3.hex` | Clear rule: one child of the Hex cache of rebar3 | Inspection and manual eviction with consent; never automatic |
| `bun.cache` | Clear rule: one package directory of the install cache of Bun | Inspection and manual eviction with consent; never automatic |
| `yarn.berry-cache` | Clear rule: one `.zip` archive of the global cache of Yarn 2 and later | Inspection and manual eviction with consent; never automatic |
| `npm.npx-cache` | Clear rule: one install of `npx` in the npm cache | Inspection and manual eviction with consent; never automatic |
| `playwright.browsers` | Clear rule: one browser build that no installation of Playwright needs | Inspection and manual eviction with consent; never automatic |
| `node-gyp.headers` | Clear rule: the headers of one Node.js version that node-gyp downloaded | Inspection and manual eviction with consent; never automatic |
| `electron.download-cache` | Clear rule: one download directory of `@electron/get` | Inspection and manual eviction with consent; never automatic |
| `firebase.emulators` | Clear rule: one emulator download of the Firebase CLI | Inspection and manual eviction with consent; never automatic |
| `corepack.cache` | Clear rule: one version of a package manager that Corepack downloaded | Inspection and manual eviction with consent; never automatic |
| `poetry.artifacts` | Clear rule: one child of the downloaded distributions of Poetry | Inspection and manual eviction with consent; never automatic |
| `conda.package-archives` | Clear rule: one downloaded package archive of a conda package cache | Inspection and manual eviction with consent; never automatic |
| `pyenv.download-cache` | Clear rule: one source archive of the download cache of pyenv | Inspection and manual eviction with consent; never automatic |
| `pre-commit.repositories` | One hook repository of the store of pre-commit, a Git clone | Inspection only: the repository check refuses each unit |
| `models.unreferenced-blobs` | Clear rule: one blob of a local model store that no manifest or revision names | Inspection and manual eviction with consent; never automatic |
| `claude-code.scratch` | Clear rule: one debug log, shell snapshot, or paste file of Claude Code, older than seven days | Inspection and manual eviction with consent; never automatic |
| `models.store-inventory` | One manifest of an Ollama store or one revision of a repository of the Hugging Face hub cache, with its private and shared blob bytes | Inspection only; never a unit |
| `xcode.device-support` | Clear rule: one OS version directory of one device support folder of Xcode | Inspection and manual eviction with consent; never automatic |
| `xcode.cache` | Clear rule: one child directory of the cache directory of Xcode | Inspection and manual eviction with consent; never automatic |
| `xcode.module-cache` | Clear rule: one child of the module cache of the DerivedData root | Inspection and manual eviction with consent; never automatic |
| `xcode.compilation-cache` | Clear rule: one child of the compilation cache of the DerivedData root | Inspection and manual eviction with consent; never automatic |
| `xcode.preview-support` | Clear rule: one simulator device of the preview or Interface Builder support data of Xcode | Inspection and manual eviction with consent; never automatic |
| `xcode.documentation-cache` | Clear rule: one child of the documentation cache of Xcode | Inspection and manual eviction with consent; never automatic |
| `simulator.caches` | Clear rule: one child of the cache directory of the simulator | Inspection and manual eviction with consent; never automatic |
| `xcode.archives` | One date directory of the archives of Xcode | Inspection only; an archive has no removal mode |
| `gradle.wrapper-dists` | Clear rule of superseded versions: one old Gradle wrapper distribution | Inspection and manual eviction with consent; never automatic |
| `android.ndk` | Clear rule of superseded versions: one old NDK version of the Android SDK | Inspection and manual eviction with consent; never automatic |
| `jetbrains.caches` | Clear rule of superseded versions: the cache directory of one older JetBrains IDE version | Inspection and manual eviction with consent; never automatic |
| `claude-code.versions` | Clear rule of superseded versions: one old version of Claude Code that the active link does not name | Inspection and manual eviction with consent; never automatic |
| `gradle.jdks` | Clear rule: one JDK that the toolchain support of Gradle downloaded | Inspection and manual eviction with consent; never automatic |
| `android.build-cache` | Clear rule: one entry of the build cache of the Android Gradle plugin | Inspection and manual eviction with consent; never automatic |
| `dart.pub-cache` | Clear rule: one hosted package version of the pub cache | Inspection and manual eviction with consent; never automatic |
| `coursier.cache` | Clear rule: one protocol directory of the download cache of Coursier | Inspection and manual eviction with consent; never automatic |
| `ivy.cache` | Clear rule: one organization directory of the resolution cache of Apache Ivy | Inspection and manual eviction with consent; never automatic |
| `electron.http-caches` | Clear rule: one cache directory of the data folder of a named Electron application | Inspection and manual eviction with consent; never automatic |
| `editor.caches` | Clear rule: one cache directory of the data folder of a named code editor | Inspection and manual eviction with consent; never automatic |
| `editor.workspace-storage` | One entry of the workspace storage of a named code editor, with the folder that it names | Inspection only; an entry has no removal mode |
| `composer.files` | Clear rule: one vendor directory of the package archives of Composer | Inspection and manual eviction with consent; never automatic |
| `cabal.packages` | Clear rule: one package directory of the Hackage source archives of cabal | Inspection and manual eviction with consent; never automatic |
| `pyenv.versions` | One installed Python version of pyenv, with the default mark and the owner command | Inspection only; a version has no removal mode |
| `rbenv.versions` | One installed Ruby version of rbenv, with the default mark and the owner command | Inspection only; a version has no removal mode |
| `nodenv.versions` | One installed Node.js version of nodenv, with the default mark and the owner command | Inspection only; a version has no removal mode |
| `rustup.toolchains` | One installed toolchain of rustup, with the default mark and the owner command | Inspection only; a version has no removal mode |
| `android.avd` | One Android virtual device, with the default mark and the owner command | Inspection only; a version has no removal mode |
| `nvm.versions` | One installed Node.js version of nvm, with the default mark and the owner command | Inspection only; a version has no removal mode |
| `java.user-jdks` | One JDK in the JDK folder of the user | Inspection only; a version has no removal mode |
| `sdkman.candidates` | One installed version of one SDKMAN! candidate, with the default mark and the owner command | Inspection only; a version has no removal mode |
| `asdf.installs` | One installed version of one asdf plugin, with the default mark and the owner command | Inspection only; a version has no removal mode |
| `mise.installed-versions` | One installed version of one mise tool, with the default mark and the owner command | Inspection only; a version has no removal mode |
| `lima.download-cache` | Clear rule: one download entry of Lima (a VM image or another file that Lima downloads) | Inspection and manual eviction with consent; never automatic |
| `colima.download-cache` | Clear rule: one downloaded file of Colima | Inspection and manual eviction with consent; never automatic |
| `sccache.cache` | Clear rule: one first-level directory of the local disk cache of sccache | Inspection and manual eviction with consent; never automatic |

The six entries from `pnpm.content-store` to `cocoapods.cache` are package and build caches of the same class as `npm.content-cache` (owner decision of 2026-11-20). They widen the developer coverage of the first release. Each one stays `proposed` until it has its own promotion evidence (section 15).

The fifteen entries from `cargo.registry-cache` to `yarn.berry-cache` are the clear rules of section 12 (owner decision of 2026-11-22). The twelve entries from `npm.npx-cache` to `claude-code.scratch` are clear rules of Milestone 4 (backlog tasks `RULE-06`, `RULE-07`, `RULE-17`, and `RULE-18`; owner decision of 2026-12-02: each new rule stays `proposed`); `pre-commit.repositories` among them has the inspection mode only, because each of its units is a Git clone. `models.store-inventory` (`RULE-17`) has the inspection mode only and an inventory in `svalnir-agent` (`rules::models`, section 12). Each one has a declaration with the inspection mode and the manual eviction, and no automatic mode, with an inspection and a discovery for a manual eviction in `svalnir-agent` (`rules::clear`). A clear rule removes data that a project can use now, so a plan of it needs the explicit consent `--include-clear`. Its layout is `proposed`, so the `evict` mode refuses it in a released build; a test build with a fixture lifecycle state gives it at most `manual_action_validated`.

The seven entries from `xcode.device-support` to `simulator.caches` are clear rules of section 12, "Xcode and Apple tool caches" (owner decision of 2026-11-30), with the modes and the limits of the paragraph above. The four entries from `gradle.wrapper-dists` to `claude-code.versions` are clear rules of section 12, "Superseded versions", with the same modes and limits. The five entries from `gradle.jdks` to `ivy.cache` are clear rules of section 12, "JVM, Android, and Dart tool caches" (backlog task `RULE-08`), with the same modes and limits. `electron.http-caches` and `editor.caches` are clear rules of section 12, "Electron applications and code editors" (backlog tasks `RULE-21` and `RULE-20`, owner decision of 2026-11-30), with the same modes and limits. `editor.workspace-storage` (backlog task `RULE-19`) has the inspection mode only, with the folder state of each entry (section 12, "Workspace storage of code editors"). `composer.files` and `cabal.packages` are clear rules of section 12, "PHP and Haskell package caches" (backlog task `RULE-09`), with the same modes and limits. The ten entries from `pyenv.versions` to `mise.installed-versions` (backlog task `RULE-16`) have the inspection mode only, with the default mark and the owner command of each unit (section 12, "Inventories of toolchains and version managers"). `lima.download-cache` and `colima.download-cache` are clear rules of section 12, "Caches of local VM tools" (backlog task `RULE-14`), with the modes and the limits of the clear rules above. `sccache.cache` is a clear rule of section 12, "Compiler caches" (backlog task `RULE-09`), with the same modes and limits. `xcode.archives` is an inspection of section 12, "Xcode and Apple tool caches": it has the inspection mode only, its layout stays `proposed` also with a fixture lifecycle state, and `clean plan` refuses it with `rule_inspection_only`.

The registry deliberately omits a universal “all application caches” rule. `application.cache-inventory` (section 12) lists the application caches for a person and has no removal mode. More adapters can be added when their ownership, lifecycle, and concurrency contracts are known.

### Registry export

The registry of this build has one revision of each rule identity below, with these layouts. Each layout is `proposed`. `cargo.build-output` (retired) and `gradle.cache-inventory` (no implementation) are not registered.

| Rule ID | Revision | Layouts |
| --- | --- | --- |
| `svalnir.expired-temporary` | `r1` | `temporary-v1` |
| `xcode.inactive-derived-data` | `r4` | `derived-data-project-v1`, `derived-data-orphan-v1` |
| `pnpm.content-store` | `r2` | `pnpm-store-v10`, `pnpm-store-v3`, `pnpm-store-root` |
| `yarn.cache` | `r2` | `yarn-classic-v6`, `yarn-berry-global-cache`, `yarn-classic-cache-root` |
| `go.build-cache` | `r2` | `go-build-cache`, `go-build-cache-root` |
| `uv.cache` | `r2` | `uv-cache`, `uv-cache-root` |
| `homebrew.download-cache` | `r1` | `homebrew-downloads` |
| `cocoapods.cache` | `r1` | `cocoapods-download-cache` |
| `project.dependency-directory` | `r16` | `user-configured`, each layout of the table "Layouts" of section 12, and the unmarked layout name (the layout name with `+unmarked`) of each layout of "Unmarked directories" of section 12 |
| `simulator.devices` | `r2` | `coresimulator-device`, `coresimulator-runtime`, `coresimulator-device-set` |
| `container.build-cache` | `r2` | `docker-desktop-disk`, `colima-disk` |
| `homebrew.cleanup` | `r2` | `homebrew-cellar-keg`, `homebrew-cache-root` |
| `git.linked-worktree` | `r2` | `git-linked-worktree` |
| `models.store-inventory` | `r1` | `ollama-manifest`, `huggingface-revision` |
| `application.cache-inventory` | `r1` | `library-caches-entry`, `container-caches-directory` |
| `mise.cache` | `r1` | `mise-cache-root` |
| `mise.installs` | `r3` | `mise-installs-root` |
| `go.module-cache` | `r1` | `go-module-cache-root` |
| `npm.content-cache` | `r1` | `npm-cache-root` |
| `pip.cache` | `r1` | `pip-cache-root` |
| `ccache.cache` | `r1` | `ccache-root` |
| `conda.packages` | `r1` | `conda-pkgs-root` |
| `cargo.registry-cache` | `r1` | `cargo-registry-v1` |
| `gradle.caches` | `r1` | `gradle-user-caches-v1` |
| `maven.repository` | `r2` | `maven-local-repository-v1` |
| `rubygems.cache` | `r1` | `rubygems-gem-cache-v1` |
| `deno.remote` | `r1` | `deno-remote-v1` |
| `deno.npm` | `r1` | `deno-npm-v1` |
| `deno.gen` | `r1` | `deno-gen-v1` |
| `nuget.packages` | `r1` | `nuget-global-packages-v1` |
| `nuget.http-cache` | `r1` | `nuget-http-cache-v1` |
| `swiftpm.cache` | `r2` | `swiftpm-shared-cache-v1` |
| `zig.global-cache` | `r1` | `zig-global-cache-v1` |
| `hex.packages` | `r1` | `hex-packages-v1` |
| `rebar3.hex` | `r1` | `rebar3-hex-v1` |
| `bun.cache` | `r1` | `bun-install-cache-v1` |
| `yarn.berry-cache` | `r1` | `yarn-berry-global-cache-v1` |
| `npm.npx-cache` | `r1` | `npm-npx-cache-v1` |
| `playwright.browsers` | `r1` | `playwright-browser-build-v1` |
| `node-gyp.headers` | `r1` | `node-gyp-devdir-v1` |
| `electron.download-cache` | `r1` | `electron-get-cache-v1` |
| `firebase.emulators` | `r1` | `firebase-emulators-v1` |
| `corepack.cache` | `r1` | `corepack-install-v1` |
| `poetry.artifacts` | `r1` | `poetry-artifacts-v1` |
| `conda.package-archives` | `r1` | `conda-package-archive-v1` |
| `pyenv.download-cache` | `r1` | `pyenv-download-cache-v1` |
| `pre-commit.repositories` | `r1` | `pre-commit-store-v1` |
| `models.unreferenced-blobs` | `r1` | `model-unreferenced-blob-v1` |
| `claude-code.scratch` | `r1` | `claude-code-scratch-v1` |
| `xcode.device-support` | `r1` | `xcode-device-support-v1` |
| `xcode.cache` | `r1` | `xcode-cache-v1` |
| `xcode.module-cache` | `r1` | `xcode-module-cache-v1` |
| `xcode.compilation-cache` | `r1` | `xcode-compilation-cache-v1` |
| `xcode.preview-support` | `r1` | `xcode-preview-devices-v1` |
| `xcode.documentation-cache` | `r1` | `xcode-documentation-cache-v1` |
| `simulator.caches` | `r1` | `coresimulator-caches-v1` |
| `xcode.archives` | `r1` | `xcode-archives-v1` |
| `gradle.wrapper-dists` | `r1` | `gradle-wrapper-dists-v1` |
| `android.ndk` | `r1` | `android-ndk-versions-v1` |
| `jetbrains.caches` | `r1` | `jetbrains-version-caches-v1` |
| `claude-code.versions` | `r1` | `claude-code-versions-v1` |
| `gradle.jdks` | `r1` | `gradle-jdks-v1` |
| `android.build-cache` | `r1` | `android-build-cache-v1` |
| `dart.pub-cache` | `r1` | `dart-pub-hosted-v1` |
| `coursier.cache` | `r1` | `coursier-cache-v1` |
| `ivy.cache` | `r1` | `ivy-cache-v1` |
| `electron.http-caches` | `r1` | `electron-http-caches-v1` |
| `editor.caches` | `r1` | `editor-caches-v1` |
| `editor.workspace-storage` | `r1` | `editor-workspace-storage-v1` |
| `composer.files` | `r1` | `composer-files-v1` |
| `cabal.packages` | `r1` | `cabal-packages-v1` |
| `pyenv.versions` | `r1` | `pyenv-versions-v1` |
| `rbenv.versions` | `r1` | `rbenv-versions-v1` |
| `nodenv.versions` | `r1` | `nodenv-versions-v1` |
| `rustup.toolchains` | `r1` | `rustup-toolchains-v1` |
| `android.avd` | `r1` | `android-avd-v1` |
| `nvm.versions` | `r1` | `nvm-versions-v1` |
| `java.user-jdks` | `r1` | `user-jdks-v1` |
| `sdkman.candidates` | `r1` | `sdkman-candidates-v1` |
| `asdf.installs` | `r1` | `asdf-installs-v1` |
| `mise.installed-versions` | `r1` | `mise-installed-versions-v1` |
| `lima.download-cache` | `r1` | `lima-download-cache-v1` |
| `colima.download-cache` | `r1` | `colima-download-cache-v1` |
| `sccache.cache` | `r1` | `sccache-disk-cache-v1` |

`svalnir policy rules --format json` prints the declaration of each registered revision: the identity, the revision, the layouts with their lifecycle states and hard-link policies, the modes, the approved roots, the markers of the reviewed data, and the owner operation ([INTERFACES.md](INTERFACES.md) section 4). The command reads the constants of the build and changes nothing. In code (backlog task `RULE-01`), not validated on a host.

The tests of `svalnir_agent::rules::export` read this document and compare it with the registry: the rule identities and revisions of the table above, the layout names (for `project.dependency-directory`, the table "Layouts" and the list "Unmarked directories" of section 12), the identities of the table of section 10, and the revisions and the arguments of the table of section 9, "Rules with an owner operation". A rule of the registry that is not in the table above, a row with no registered rule, a different revision, a different layout name, and a different owner command fail the tests. A change of the registry thus needs the change of this document in the same commit.

### Rule families after the first release

The families of Milestone 4 (owner decision of 2026-11-20) are in the registry: the project dependency and build directories as `project.dependency-directory`, the simulator devices and runtimes as `simulator.devices`, the container build cache as `container.build-cache`, Homebrew cleanup as `homebrew.cleanup`, and Git worktrees as `git.linked-worktree`. Each one is `proposed`. `project.dependency-directory` also has the manual eviction in code (owner decision of 2026-11-22), `homebrew.cleanup` has a manual owner operation (section 9), and the others have the inspection mode only; a mode beyond inspection needs its own support matrix, action gates, and promotion evidence (section 15).

## 11. Initial automatic targets

### `svalnir.expired-temporary`

**Purpose:** Retire Svalnir's own explicitly disposable intermediate data without risking policy or recovery state.

**Roots:** A dedicated per-user temporary-cache namespace, proposed as `~/Library/Caches/Svalnir/Temporary/`. The final path is a packaging decision; the rule binds the actual verified root identity.

**Candidate:** A generation or item created by Svalnir with an internal lifecycle identity, purpose, expiry, and owner record. It must contain only regenerable intermediate material. User-provided originals, completed exports, credentials, grants, catalogs requiring recovery, and operation journals never enter this namespace.

**Admission:** No live operation holds a use lease. The producer has sealed the unit against further writes under Svalnir's internal protocol, required retention has elapsed, and the complete target set is bounded. An orphan requires reconciliation with operation state before eligibility; a filename alone cannot establish that it is abandoned.

This build has no producer of temporary items and no record of their use leases. The discovery for an eviction thus gives the rule a lease state that is not known, which blocks each item, and the fresh check before a step gives an unknown activity. The rule has no candidate that can be evicted until a build has the producer and the lease record.

Sealing coordinates Svalnir's writers; it does not prevent another same-user process from modifying user-writable storage. The adapter still needs a tested confinement protocol and fresh identity checks within the specifically disposable namespace. A lifecycle marker or cooperative lease is not proof against an adversarial writer.

**Action:** User-scope permanent eviction under the corresponding grant, or supported manual Trash. Deleting old temporary data must not require destroying the journal needed to record that deletion.

**Charge and result:** Checked `work_bytes` sum for the sealed verified set, plus entry/time ceilings. Record individual removal effects and remeasure capacity. Rebuild or recreation cost depends on the intermediate purpose and is shown before authorization.

**Required evidence:** Active-use exclusion, crashes before sealing, substituted lifecycle records, reused filenames, zero-space journal failure, partial cleanup, and recovery without deleting an active generation. A helper-owned temporary namespace, if introduced, is a separately scoped root with its own grant and evidence.

### `xcode.inactive-derived-data`

**Purpose:** Retire selected reproducible developer output while preserving unique artifacts and ongoing work.

Apple documents the default DerivedData location as `~/Library/Developer/Xcode/DerivedData`, with indexes, logs, and build products; locations can be customized or shared. Archives have a separate default location. These facts justify discovery, not deletion of every descendant. [Xcode location guidance][xcode-locations]

**Roots:** Verified configured locations with positive project/layout attribution. The default path is a hint. Custom paths overlapping source, archives, or mixed-use directories fail eligibility.

**Candidate:** A fixed supported generated subset belonging to one identified workspace and producer/layout version. Do not recursively remove the entire DerivedData root or assume every child is disposable. Retain dSYM bundles, archives, signing material, user-added files, databases, and unknown subtrees; if a unit cannot preserve exclusions, skip it. The one exception to a generated subset is the manual layout of an orphan project directory (paragraph "Orphan project directories" below).

**Admission:** The supported activity protocol must cover Xcode, command-line builds, indexing, tests, and relevant shared consumers. An old directory or absent IDE window is insufficient. Shared module or compilation caches are not implicitly owned by one project. Producer versions and concrete generated subsets remain unvalidated until recorded in the adapter's support matrix.

The evidence that no producer process runs is a process inventory of the caller, with the monotonic time of the inventory. The rule compares that time with the time of the assessment of each unit. An inventory that is older than the evidence expiry of the activity protocol, that has a time after the assessment, or that cannot be compared with a monotonic time does not show inactivity: the activity of the unit is unknown, and the unit is not a candidate. Evidence that a producer process runs blocks a unit at each age.

The caller makes the inventory from the process table immediately before the discovery of the root: the executable name of each process whose effective or real user is the user of the discovery. A process that exited during the reading is not in the inventory. For a denied identity query, the owner query decides: a process of a different user is out of the scope; a process of the user is not in the inventory only when it passes the platform gate of section 6 (a refusal with `EPERM`, an executable on the sealed system volume, and Apple platform code); each other such process makes the evidence unknown. The inventory is complete only when each other process gave its user and its executable path, or, for an executable with no current name (section 6, "Use by a running process"), its text image with a path: the executable name of such a process is the last component of the path that the kernel gives for its text image, which is the name of the program before its file was removed or replaced (owner decision of 2026-12-01, defect D-20 of host run 5). A text image that cannot be read, or that has no path, makes the evidence unknown. A query that failed for a different cause, a process list that cannot be read, a list with no process, or a clock that gives no time makes the evidence unknown. The observation time is the time before the first query.

The rule examines the lock of the build database of a project (`Build/Intermediates.noindex/XCBuildData/build.db`) for each unit of that project. A project with no build database has no lock evidence, so each of its units has an unknown activity. Thus, after the unit `Build/Intermediates.noindex` of a project is evicted, the units `Build/Products` and `Index.noindex` of that project are not candidates until a build makes the database again. The three units of a project are evicted together only when one batch has them. The revision that is promoted keeps this property (owner decision of 2026-12-02, section 15).

The project that owns a unit comes from the `WorkspacePath` value of the `info.plist` file of its DerivedData directory. The user can write that file, so the value is attribution evidence of the same user and not a protected record: a same-user process that changes it can change which project the rule examines. It cannot move a unit out of the verified root, and it gives no access to the data of a different user. The value can also name a network volume or an automounter path. The rule examines it only with the local check of section 4: a project path on a filesystem that is not local, or for which the mount table has no mount, makes predicate 4 `unknown` with the reason `source_not_local`, and the rule makes no call on that path. A project path with a symbolic link also makes predicate 4 `unknown`, because the rule does not follow it, and makes predicate 7 `unknown`, because the text of the path then does not show whether the project overlaps the root. The rule does not compare the name hash of the project directory with `WorkspacePath`.

Each child of a unit must be on a fixed allow-list of the children that the build system makes. A unit with a child that the list does not accept is skipped whole with the reason `unsupported_layout`: no part of it is a candidate, and nothing in it is removed. The comparison is exact, so a name in another case or another spelling is not accepted. The list of this revision is:

| Unit | Accepted children |
| --- | --- |
| `Build/Products` | A directory `CONFIGURATION` or `CONFIGURATION-PLATFORM`, where `CONFIGURATION` is `Debug` or `Release` and `-PLATFORM` is one of `-iphoneos`, `-iphonesimulator`, `-appletvos`, `-appletvsimulator`, `-watchos`, `-watchsimulator`, `-xros`, `-xrsimulator`, `-maccatalyst`, or `-driverkit` |
| `Build/Intermediates.noindex` | A directory `NAME.build` with a name that is not empty; the directories `XCBuildData`, `PrecompiledHeaders`, `ExplicitPrecompiledModules`, and `SwiftExplicitPrecompiledModules`; a directory `GeneratedModuleMaps` or `GeneratedModuleMaps-PLATFORM` with a suffix of the first row |
| `Index.noindex` | The directories `DataStore`, `Build`, and `PrecompiledHeaders` |
| Each unit | The regular file `.DS_Store`, the view settings that Finder writes in a directory that a person opened |

The deny-list of the candidate paragraph is a second check. It applies to each entry at each depth, also below an accepted child, and its reason is `protected_data`. The allow-list examines the children of a unit only, so a file that a person puts below an accepted child with a name that the deny-list does not have stays a residual risk of the revision. A unit with a `.git` object or a Git directory at any depth is skipped with `nested_repository` (section 6, "Repositories in a unit"). The package checkouts of a project directory are in `SourcePackages`, which is not a unit, so the exception for the checkouts of Swift Package Manager applies to no unit of the layout `derived-data-project-v1`.

This list is a first list from the public knowledge of the Xcode build output. It is not verified. A configuration name is free text in a project, so a project with another configuration, or a producer version with another child, has units that the rule skips; that is the safe failure. Promotion evidence from real Xcode installations of each supported producer version must confirm the list, or change it in a new revision, before the layout leaves `proposed` (section 15).

**Action and charge:** User-scope bounded eviction of the fixed eligible set, never a root override. Use conservative per-object `work_bytes` and entry limits; large indivisible outputs do not bypass batch limits.

**Impact:** The user accepts indexing/build latency and possible restoration of dependencies only where the approved subset requires it. Missing sources or uncertain rebuild prerequisites disqualify a candidate. First-release implementation must establish a useful tested subset rather than claim universal DerivedData safety.

**Orphan project directories.** Revision `r2` added the layout `derived-data-orphan-v1` (owner decision of 2026-11-22, the prune rule of Plonge). The layout `derived-data-project-v1` keeps its behaviour: a unit of a project whose project is gone stays a skipped unit with `not_regenerable`. The unit of the new layout is the whole project directory `NAME-HASH` of a project whose `WorkspacePath` names a path that is gone. The path is gone only when each of these is true:

- It is a plain absolute path, and the mount table reports its filesystem as local.
- The walk of its components finds a component that does not exist, with no symbolic link before it.
- It is not below `/Volumes/NAME` when no mount has the mount point `/Volumes/NAME`. A project on an external disk or a network volume that is not connected is not gone, and its directory is not a unit.
- The deepest directory that exists above the path is on the data volume or on `/` and has one entry or more. A volume that is not connected and has its mount point outside `/Volumes` leaves an empty directory on the data volume, so a path below an empty directory, or below a directory on a different device, is not gone (revision `r4`).

A path that fails one of these conditions has an unknown state, and its directory is not a unit. The final check of the discovery reads the mount table again and applies the same conditions.

The data of a project that no longer exists has no use, so predicate 4 is satisfied by the examined absence of the project. These guards apply:

- The measurement refuses a project directory that holds a Git repository at any depth (`nested_repository`, section 6, "Repositories in a unit"). A repository in `SourcePackages/checkouts/*` or in `SourcePackages/repositories/*` does not refuse the unit in a manual eviction, when the check with no pins of section 6 admits it (revision `r3`). The plan then has the list of admitted repositories. A checkout with an edit or a local commit, a clone with no remote `origin`, and a commit that no remote-tracking reference or tag holds refuse the unit, so that work stays. This is stricter than Plonge, which refuses only a repository with edits. Each other repository, also one in a deeper path, refuses the unit.
- The deny-list of the candidate paragraph applies at each depth. The allow-list of the children of a unit does not apply.
- A process of the producer, or a held lock of a build database, blocks the unit. A project directory with no build database has no lock to examine, because no build runs for a project that is gone.
- The age is the time since the newest of `LastAccessedDate`, the times of the project directory and of `info.plist`, and the newest change below the directory. It must be at least the minimum age of the rule.

Before the step, the coordinator examines the unit again. The unit must still be a project directory of the root with the name form of the rule, with an `info.plist` whose project is still gone. A project that is present again gives `workspace_present`, and a path whose state the rule cannot show gives `workspace_state_unknown`.

The layout is for a manual eviction only. The discovery for an automatic eviction gives none of its units. A fixture lifecycle state of a test build gives the layout at most `manual_action_validated`. The layout is `proposed`.

## 12. Additional developer integrations

### `project.dependency-directory`

**Purpose:** Show the generated dependency, build, and cache directories of the projects of the user, which a package manager or a build tool makes again from the files of the project, with the evidence that a later manual removal needs.

**Roots:** The roots of the request (section 4): the search roots that the user names in the configuration or with `--root`, and the project roots that mise records. The rule has no default location and never walks the whole home directory. The declaration gives the base `user_selected` (section 3) as a hint; "Approved roots" below gives the root that a plan binds.

**Candidate:** One generated directory of one project, in a layout of the table "Layouts" or of the configuration ("User-configured layouts" below). The name of a directory is never sufficient: the directory that holds the first name of the layout must have a project marker of the layout, the unit must have the inner marker of the layout when the layout has one, and the unit must have no entry at a protected path of the layout. The one exception is a manual plan with `--allow-unmarked` ("Unmarked directories" below), which accepts a directory with no project marker for ten distinctive layouts and keeps each other check.

**Layouts:** Each layout is data in the rule: a stable layout name, the directory, the project markers, an inner marker, the protected paths, whether a directory with no marker can be a unit of a manual plan ("Unmarked directories" below), the owner workflow that the report shows, and the consequence of a removal. The column "Reclaim figure" is the reclaim basis of the layout: the figure of the inspection when the volume does not report the private size of each counted file. When the volume reports it, the figure of each layout is the private allocated bytes of the unit ([RESOURCE_MODEL.md](RESOURCE_MODEL.md) section 8), which count no block that the unit shares with a clone or a hard link outside it. Each layout of this table has the lifecycle state `proposed` (section 2). The coverage follows the project rules of a reference tool that the untracked file PROJECT_REFERENCES.md names, with a project marker for each name: the reference matches some names with no marker, and this rule does not. The layouts that the reference does not have follow the documentation and the source of their producers; a layout whose producer writes no reliable file in the unit or beside it is not in the table ("Names that stay outside the rule" below).

| Layout | Directory | Project marker beside it | Inner marker | Protected paths | Owner workflow | Reclaim figure |
| --- | --- | --- | --- | --- | --- | --- |
| `node-modules` | `node_modules` | `package.json` | None | None | The install command of the package manager | None: pnpm and Bun link package files from a store with hard links or clones |
| `python-venv` | `.venv` | `pyproject.toml`, `requirements.txt`, `setup.py`, or `Pipfile` | `pyvenv.cfg` | None | `uv sync`, or `python3 -m venv` and an install | None: uv can link files from its cache with clones or hard links |
| `python-venv-plain` | `venv` | As `python-venv` | `pyvenv.cfg` | None | As `python-venv` | As `python-venv` |
| `cocoapods-pods` | `Pods` | `Podfile` | `Manifest.lock` | None | `pod install` | The allocated size |
| `cargo-target` | `target` | `Cargo.toml` | `CACHEDIR.TAG` | None | `cargo clean` | The allocated size. A file with each of its names in the unit counts one time (hard-link policy `confined`, section 6) |
| `maven-target` | `target` | `pom.xml` | None | None | `mvn clean` | The allocated size |
| `sbt-target` | `target` | `build.sbt` | None | None | `sbt clean` | The allocated size |
| `sbt-meta-target` | `project/target` | `build.sbt` | None | None | The next start of sbt | The allocated size |
| `next-build` | `.next` | `package.json` | None | None | `next build` or the development server | The allocated size |
| `turbo-cache` | `.turbo` | `turbo.json` or `package.json` | None | None | The next `turbo run` | The allocated size |
| `svelte-kit` | `.svelte-kit` | `package.json` | None | None | `svelte-kit sync`, a build, or the development server | The allocated size |
| `astro` | `.astro` | `package.json` | None | None | `astro sync` or the development server | The allocated size |
| `parcel-cache` | `.parcel-cache` | `package.json` | None | None | The next build of Parcel | The allocated size |
| `nuxt-build` | `.nuxt` | A file `nuxt.config.*` | `nuxt.d.ts` | None | `nuxt prepare`, the development server, or `nuxt build` | The allocated size |
| `nuxt-output` | `.output` | As `nuxt-build` | `nitro.json` | None | `nuxt build` or `nuxt generate` | The allocated size |
| `nitro-output` | `.output` | A file `nitro.config.*` | `nitro.json` | None | `nitro build` | The allocated size |
| `wxt-output` | `.output` | `wxt.config.ts` | None | None | `wxt build` or `wxt zip` | The allocated size |
| `angular-cache` | `.angular/cache` | `angular.json` or `.angular.json` | None | None | `ng cache clean` | The allocated size |
| `nx-cache` | `.nx/cache` | `nx.json` | None | None | `nx reset` | The allocated size |
| `nx-workspace-data` | `.nx/workspace-data` | `nx.json` | None | None | `nx reset` | The allocated size |
| `docusaurus` | `.docusaurus` | A file `docusaurus.config.*` | `globalData.json` | None | `docusaurus clear`, then `docusaurus start` or `docusaurus build` | The allocated size |
| `storybook-static` | `storybook-static` | A directory `.storybook` | `index.json` | None | `storybook build` | The allocated size |
| `gatsby-cache` | `.cache` | A file `gatsby-config.*` | `default-html.js` | None | `gatsby clean`, then `gatsby develop` or `gatsby build` | The allocated size |
| `gatsby-public` | `public` | As `gatsby-cache` | `page-data/app-data.json` | None | `gatsby clean`, then `gatsby build` | The allocated size |
| `yarn-cache` | `.yarn/cache` | `.yarnrc.yml` | None | None | `yarn install` | The allocated size |
| `yarn-unplugged` | `.yarn/unplugged` | `.yarnrc.yml` | None | None | `yarn install` | The allocated size |
| `vercel-output` | `.vercel/output` | `package.json` or `vercel.json` | `config.json` | None | `vercel build` | The allocated size |
| `wrangler-tmp` | `.wrangler/tmp` | `wrangler.toml`, `wrangler.json`, or `wrangler.jsonc` | None | None | The next `wrangler dev` or `wrangler deploy` | The allocated size |
| `vitepress-cache` | `.vitepress/cache` | `.vitepress/config.js`, `.vitepress/config.ts`, `.vitepress/config.mjs`, or `.vitepress/config.mts` | None | None | The next `vitepress dev` or `vitepress build` | The allocated size |
| `vitepress-dist` | `.vitepress/dist` | As `vitepress-cache` | None | None | `vitepress build` | The allocated size |
| `vuepress-temp` | `.vuepress/.temp` | `.vuepress/config.ts`, `.vuepress/config.js`, or `.vuepress/config.mjs` | None | None | The next `vuepress dev` or `vuepress build` | The allocated size |
| `vuepress-dist` | `.vuepress/dist` | As `vuepress-temp` | None | None | `vuepress build` | The allocated size |
| `expo` | `.expo` | `app.json`, `app.config.js`, or `app.config.ts` | `README.md` | None | The next `npx expo start` | The allocated size |
| `wxt` | `.wxt` | `wxt.config.ts` | None | None | The next `wxt prepare`, `wxt`, or `wxt build` | The allocated size |
| `bower-components` | `bower_components` | `bower.json` | None | None | `bower install` | The allocated size |
| `rollup-typescript-cache` | `.rollup.cache` | A file `rollup.config.*` | None | None | The next build of Rollup with the TypeScript plugin | The allocated size |
| `react-router-types` | `.react-router` | `react-router.config.ts` or `react-router.config.js` | None | None | `react-router typegen` or the development server | The allocated size |
| `nyc-output` | `.nyc_output` | `package.json` | None | None | The next test run with `nyc` | The allocated size |
| `node-dist` | `dist` | `package.json` | None | None | The build script of the project | The allocated size |
| `python-dist` | `dist` | `pyproject.toml` or `setup.py` | None | None | `python3 -m build` | The allocated size |
| `python-egg-info` | A directory `*.egg-info` | `setup.py`, `pyproject.toml`, or `setup.cfg` | `PKG-INFO` | None | The next build or install of the package, for example `python3 -m build` or `pip install -e .` | The allocated size |
| `node-coverage` | `coverage` | `package.json` | `coverage-final.json` | None | A test run with coverage, for example `jest --coverage` or `vitest run --coverage` | The allocated size |
| `pycache` | `__pycache__` | A file `*.py` | None | None | The next import of the modules | The allocated size |
| `pytest-cache` | `.pytest_cache` | `pyproject.toml`, `pytest.ini`, `setup.cfg`, `tox.ini`, `setup.py`, or `conftest.py` | `CACHEDIR.TAG` | None | `pytest --cache-clear` | The allocated size |
| `mypy-cache` | `.mypy_cache` | `pyproject.toml`, `mypy.ini`, `.mypy.ini`, `setup.cfg`, or `setup.py` | `CACHEDIR.TAG` | None | The next run of mypy | The allocated size |
| `ruff-cache` | `.ruff_cache` | `pyproject.toml`, `ruff.toml`, or `.ruff.toml` | `CACHEDIR.TAG` | None | `ruff clean` | The allocated size |
| `tox` | `.tox` | `tox.ini`, `pyproject.toml`, or `setup.cfg` | None | None | `tox --recreate` | None, as `python-venv` |
| `nox` | `.nox` | `noxfile.py` | None | None | The next run of `nox` | None, as `python-venv` |
| `pixi` | `.pixi` | `pixi.toml` or `pyproject.toml` | `.gitignore` | `config.toml` | `pixi install` | None: Pixi links the files of an environment from its package cache with hard links |
| `coverage-html` | `htmlcov` | `.coveragerc`, `pyproject.toml`, `setup.cfg`, or `tox.ini` | `status.json` | None | `coverage html` | The allocated size |
| `pdm-build` | `.pdm-build` | `pyproject.toml` | None | None | The next `pdm build` | The allocated size |
| `pyre` | `.pyre` | `.pyre_configuration` | None | None | `pyre stop`, then the next run of Pyre | The allocated size |
| `gradle-project-cache` | `.gradle` | `build.gradle`, `build.gradle.kts`, `settings.gradle`, or `settings.gradle.kts` | None | None | `gradle --stop`, then a removal | The allocated size |
| `kotlin-project-data` | `.kotlin` | `settings.gradle` or `settings.gradle.kts` | None | None | `gradle --stop`, then a removal | The allocated size |
| `android-cxx` | `.cxx` | As `gradle-project-cache` | None | None | The next Gradle build or sync of the module | The allocated size |
| `android-external-native-build` | `.externalNativeBuild` | As `gradle-project-cache` | None | None | The next Gradle build or sync of the module | The allocated size |
| `gradle-build` | `build` | As `gradle-project-cache` | None | None | `gradle clean` | The allocated size |
| `setuptools-build` | `build` | `pyproject.toml` or `setup.py` | None | None | The next build of the package | The allocated size |
| `flutter-build` | `build` | `pubspec.yaml` | None; the project must have the file `.flutter-plugins-dependencies` | None | `flutter clean`, then `flutter build` or `flutter run` | The allocated size |
| `cmake-build` | `build` | `CMakeLists.txt` | `CMakeCache.txt` | None | A new configure and build, for example `cmake -S . -B build` and `cmake --build build` | The allocated size |
| `clion-cmake-build` | A directory `cmake-build-*` | `CMakeLists.txt` | `CMakeCache.txt` | None | A new configure and build of the CMake profile in CLion | The allocated size |
| `clangd-index` | `.cache/clangd/index` | `compile_commands.json`, `compile_flags.txt`, or `build/compile_commands.json` | None | None | The next background index of clangd | The allocated size |
| `ccls-cache` | `.ccls-cache` | `.ccls` or `compile_commands.json` | None | None | The next index of ccls | The allocated size |
| `sphinx-build-separate` | `build` | `Makefile` or `make.bat` | `doctrees/environment.pickle`; the project must have the file `source/conf.py` | None | `make clean`, then `make html` | The allocated size |
| `mix-build` | `_build` | `mix.exs` | None | `*/rel`, `*/lib/*/src` | `mix clean --deps`, then `mix compile` | The allocated size |
| `mix-cover` | `cover` | `mix.exs` | None | None | `mix test --cover` | The allocated size |
| `dune-build` | `_build` | `dune-project` | `log` | None | `dune clean`, then `dune build` | The allocated size |
| `sphinx-build` | `_build` | `conf.py` | `doctrees/environment.pickle` | None | `make clean`, then `make html` | The allocated size |
| `elixir-ls` | `.elixir_ls` | `mix.exs` | `.gitignore` | None | The next start of ElixirLS | The allocated size |
| `lexical` | `.lexical` | `mix.exs` | `.gitignore` | None | The next start of Lexical | The allocated size |
| `expert` | `.expert` | `mix.exs` | `.gitignore` | None | The next start of Expert | The allocated size |
| `dotnet-obj` | `obj` | A file `*.csproj`, `*.fsproj`, or `*.vbproj` | `project.assets.json` | None | `dotnet clean`, then `dotnet restore` | The allocated size |
| `dotnet-bin` | `bin` | As `dotnet-obj` | None; the project must have the file `obj/project.assets.json` | None | `dotnet clean` | The allocated size |
| `dotnet-artifacts-bin` | `artifacts/bin` | `Directory.Build.props` | None | None | `dotnet clean` | The allocated size |
| `dotnet-artifacts-obj` | `artifacts/obj` | `Directory.Build.props` | None | None | `dotnet clean`, then `dotnet restore` | The allocated size |
| `swiftpm-build` | `.build` | `Package.swift` | `workspace-state.json` | None | `swift package reset`, or `swift package clean` to keep the checkouts | The allocated size |
| `xcode-project-derived-data` | `DerivedData` | A directory `*.xcworkspace` or `*.xcodeproj`, or the file `Package.swift` | None | None | A build in Xcode or with `xcodebuild -derivedDataPath DerivedData` | The allocated size |
| `carthage-build` | `Carthage/Build` | `Cartfile` | None; the project must have the file `Cartfile.resolved` | None | `carthage bootstrap` or `carthage build` | The allocated size |
| `zig-cache` | `.zig-cache` | `build.zig` | None | None | The next `zig build` | The allocated size |
| `zig-cache-legacy` | `zig-cache` | `build.zig` | None | None | The next `zig build` of Zig before 0.13 | The allocated size |
| `bundler-vendor` | `vendor/bundle` | `Gemfile` or `gems.rb` | None | None | `bundle install` | The allocated size |
| `composer-vendor` | `vendor` | `composer.json` | `composer/installed.json`; the project must have the file `composer.lock` | None | `composer install` | The allocated size |
| `rails-tmp-cache` | `tmp/cache` | `config.ru` | None | None | `bin/rails tmp:cache:clear` | The allocated size |
| `symfony-var-cache` | `var/cache` | `symfony.lock` | None; the project must have the file `bin/console` | `*/sessions`, `*/pools/app`, `*/http_cache` | `php bin/console cache:clear`, then `cache:warmup` | The allocated size |
| `dart-tool` | `.dart_tool` | `pubspec.yaml` | `package_config.json` | None | `dart pub get` or `flutter pub get` | The allocated size |
| `bloop` | `.bloop` | `build.sbt`, `build.mill`, or `build.sc` | None | None | A new import of the build (Metals, or `sbt bloopInstall`) | The allocated size |
| `metals` | `.metals` | As `bloop` | None | None | The next start of Metals | The allocated size |
| `scala-cli-build` | `.scala-build` | `project.scala`, a file `*.scala`, or a file `*.sc` | None | None | The next `scala-cli compile` or `scala-cli run` | The allocated size |
| `clojure-cpcache` | `.cpcache` | `deps.edn` | None | None | The next run of `clojure` or `clj` | The allocated size |
| `shadow-cljs-cache` | `.shadow-cljs` | `shadow-cljs.edn` | None | `config.edn` | The next build of shadow-cljs | The allocated size |
| `mill-out` | `out` | `build.mill` or `build.sc` | `mill-out-lock` | None | `./mill clean` | The allocated size |
| `godot` | `.godot` | `project.godot` | `.gdignore` | `export_credentials.cfg` | The next open of the project in the editor | The allocated size |
| `godot3-import` | `.import` | `project.godot` | None | None | The next open of the project in the editor of Godot 3 | The allocated size |
| `unity-library` | `Library` | `ProjectSettings/ProjectVersion.txt` | None; the project must have the file `Packages/manifest.json` | None | The next open of the project in the Unity editor | The allocated size |
| `unity-temp` | `Temp` | As `unity-library` | None; as `unity-library` | None | The editor clears it when it closes the project | The allocated size |
| `unity-logs` | `Logs` | As `unity-library` | None; as `unity-library` | None | The next open of the project in the editor writes new logs | The allocated size |
| `unreal-intermediate` | `Intermediate` | A file `*.uproject` | None | None | The next build of the project | The allocated size |
| `unreal-derived-data-cache` | `DerivedDataCache` | As `unreal-intermediate` | None | None | The next load of the content in the editor | The allocated size |
| `stack-work` | `.stack-work` | `stack.yaml` | `stack.sqlite3` | None | `stack clean --full`, then `stack build` | The allocated size |
| `stack-work-package` | `.stack-work` | `package.yaml` or a file `*.cabal` | None | None | As `stack-work` | The allocated size |
| `cabal-dist-newstyle` | `dist-newstyle` | `cabal.project` or a file `*.cabal` | `cache/plan.json` | None | `cabal clean`, then `cabal build` | The allocated size |
| `elm-stuff` | `elm-stuff` | `elm.json` | `0.19.1/lock` | None | `elm make` | The allocated size |
| `terraform-providers` | `.terraform/providers` | A file `*.tf` or `*.tf.json` | None | None | `terraform init` | The allocated size |
| `terraform-modules` | `.terraform/modules` | As `terraform-providers` | `modules.json` | None | `terraform init` or `terraform get` | The allocated size |
| `cdk-out` | `cdk.out` | `cdk.json` | `manifest.json` | `synth.lock`, `read.*.lock` | `cdk synth` | The allocated size |
| `aws-sam` | `.aws-sam` | `samconfig.toml`, `template.yaml`, or `template.yml` | `build.toml` | None | `sam build` | The allocated size |
| `serverless` | `.serverless` | `serverless.yml`, `serverless.ts`, `serverless.js`, or `serverless.json` | `serverless-state.json` | `dev` | `serverless package` or `serverless deploy` | The allocated size |
| `renv-library` | `renv/library` | `renv.lock` | None | None | `renv::restore()` | The allocated size |
| `renv-staging` | `renv/staging` | `renv.lock` | None | None | The next install of renv | The allocated size |
| `renv-sandbox` | `renv/sandbox` | `renv.lock` | None | None | The next start of R in the project | The allocated size |
| `direnv` | `.direnv` | `.envrc` | `CACHEDIR.TAG` | `flake-profile*`, `nix-profile*` | `direnv reload` | The allocated size |
| `devenv` | `.devenv` | `devenv.nix` | None | `state` | `devenv shell` | The allocated size |
| `jekyll-cache` | `.jekyll-cache` | `_config.yml`, `_config.yaml`, or `_config.toml` | None | None | `jekyll clean` | The allocated size |
| `hugo-resources` | `resources/_gen` | `hugo.toml`, `hugo.yaml`, `hugo.yml`, `hugo.json`, or `config.toml` | None | None | `hugo` | The allocated size |
| `mkdocs-site` | `site` | `mkdocs.yml` or `mkdocs.yaml` | `search/search_index.json` | None | `mkdocs build` | The allocated size |
| `jekyll-site` | `_site` | `_config.yml` or `_config.toml` | None | None | `jekyll build` | The allocated size |
| `mdbook-output` | `book` | `book.toml` | None | None | `mdbook build` | The allocated size |
| `quarto-scratch` | `.quarto` | `_quarto.yml` or `_quarto.yaml` | None | None | The next `quarto render` or `quarto preview` | The allocated size |

The allocated size is not exclusive storage (section 7). The rules of the table:

- A project marker is a regular file or a directory: the layout states which. The bundles `*.xcworkspace` and `*.xcodeproj` of `xcode-project-derived-data` are directories, and a layout can also name a plain directory, for example a configuration directory such as `.storybook`. A marker with `*` or `?` is a pattern: `*` matches each sequence of bytes, `?` matches one byte, and the comparison keeps the case of the letters. A marker that is a symbolic link is not a marker, and a directory marker that is a symbolic link to a directory is not a marker.
- A marker can be a path of at most four names in a subdirectory of the directory that holds the first name of the layout, with no pattern, for example `ProjectSettings/ProjectVersion.txt`. The first name of a marker path of a layout of the table can be the first name of the layout, for example `.vitepress/config.ts` of `vitepress-cache`: the unit is `.vitepress/cache`, so the marker is not in the unit. Each directory on its way must be a directory of the user, not a symbolic link, and its last name must have the kind of the marker; else the marker is not present.
- The directory of a layout has one, two, or three names, such as `vendor/bundle`, `.terraform/providers`, or a user-configured `gen/cache/v1`. The project marker is in the directory that holds the first name, and each leading name must be a directory of the user on the same device, not a symbolic link (else `unit_path_not_plain`). No leading name, for example `vendor`, `.terraform`, `.yarn`, `.nx`, or `renv`, is a unit; the walk enters it as an ordinary directory, and its other entries stay.
- The first name of a layout can be a pattern with `*` and `?`, for example `*.egg-info` of `python-egg-info` or `cmake-build-*` of `clion-cmake-build`, which the walk compares with the rules of a marker pattern (bytes, with the case kept) to the entries that it read for the directory: a pattern reads no directory again. A pattern never matches a name of the skip list below. A layout with a pattern name is generic unless the layout states that its name is distinctive; both pattern layouts of the table are generic. The pattern `cmake-build-*` never matches `build`, so a project with `build` and `cmake-build-debug` has one unit of `cmake-build` and one of `clion-cmake-build`. A directory that a literal name and a pattern of two layouts both match follows the rule of the next item.
- When two layouts have the same directory, such as `target`, `build`, `_build`, `.output`, `.stack-work`, or `vendor`, or a literal and a pattern of two layouts match one directory, the first layout in the sequence of the table whose marker is present gives the unit. A layout of the configuration comes after each layout of the table. `bundler-vendor` comes before `composer-vendor`, so a `vendor` that holds a unit of `vendor/bundle` is refused with `overlaps_unit`.
- A distinctive name, such as `node_modules`, `.next`, `__pycache__`, `.godot`, or `.terraform/providers`, with no project marker of its layout is listed as `project_marker_missing`, and the walk does not enter it. With `--allow-unmarked`, a directory of one of the layouts of "Unmarked directories" below is a unit of the unmarked layout name of its layout instead. A generic name, such as `venv`, `target`, `dist`, `build`, `_build`, `obj`, `bin`, `project/target`, `coverage`, `.output`, `artifacts/bin`, `artifacts/obj`, `vendor`, `vendor/bundle`, `tmp/cache`, `var/cache`, `out`, `resources/_gen`, `site`, `public`, `Library`, `Temp`, `Logs`, `Intermediate`, `DerivedDataCache`, or a directory that `*.egg-info` or `cmake-build-*` matches, with no marker is an ordinary directory: the report does not list it, and the walk enters it.
- A unit with no inner marker of its layout is refused with `unsupported_layout`. An inner marker can be a path of more than one name in the unit, such as `composer/installed.json`. A unit is also refused with `unsupported_layout` when its layout names a project file and the project has no regular file at that path, reached through directories that are not symbolic links: `obj/project.assets.json` for `dotnet-bin`, `.flutter-plugins-dependencies` for `flutter-build`, `source/conf.py` for `sphinx-build-separate`, `Cartfile.resolved` for `carthage-build`, `composer.lock` for `composer-vendor`, `bin/console` for `symfony-var-cache`, and `Packages/manifest.json` for `unity-library`, `unity-temp`, and `unity-logs`. These names are generic, or the producer writes no file of its own in the unit: the project file shows that the producer builds the project, and for Composer and Carthage it records the versions that the next install uses. The documentation of Unity names `Packages/manifest.json` as the package manifest of each project, so with `ProjectSettings/ProjectVersion.txt` it shows a Unity project; Unity writes no file at a fixed path in `Library`, `Temp`, or `Logs` that its documentation names. Unreal Engine documents no file at a fixed path in `Intermediate` or `DerivedDataCache`, so these layouts have no inner marker and rely on `*.uproject`. Cargo, pytest, mypy, Ruff, and the `layout` functions of direnv write `CACHEDIR.TAG` in the directories that they make; a restore of a .NET SDK project writes `obj/project.assets.json`; Swift Package Manager writes `.build/workspace-state.json`; CMake writes `CMakeCache.txt` in each build tree, also in the `cmake-build-*` directories of CLion; `storybook build` writes `storybook-static/index.json`; Gatsby copies `.cache/default-html.js` at each start and `gatsby build` writes `public/page-data/app-data.json`; the `egg_info` command of setuptools writes `PKG-INFO` in each `*.egg-info` directory; dune writes `_build/log`; Mill 1 writes `out/mill-out-lock`; `pub get` writes `.dart_tool/package_config.json`; the editor of Godot 4 writes `.godot/.gdignore`; Pixi, ElixirLS, Lexical, and Expert write `.gitignore` in their directories; each planning of cabal writes `dist-newstyle/cache/plan.json`; each compile of Elm 0.19.1 writes `elm-stuff/0.19.1/lock`; Stack writes `stack.sqlite3` in the work directory of the project; `terraform init` writes `.terraform/modules/modules.json`; a synthesis of the AWS CDK writes `cdk.out/manifest.json`; `sam build` writes `.aws-sam/build.toml`; a package of the Serverless Framework writes `.serverless/serverless-state.json`; a production build of Nitro writes `.output/nitro.json`; Nuxt writes `.nuxt/nuxt.d.ts`; Docusaurus writes `.docusaurus/globalData.json`; `vercel build` writes `.vercel/output/config.json`; the default reporters of Jest and Vitest write `coverage/coverage-final.json`; `make html` of Sphinx writes `doctrees/environment.pickle`; the search plugin of MkDocs, which is on by default, writes `site/search/search_index.json`; and Expo CLI writes `.expo/README.md` each time that it uses the directory.
- A protected path is relative to the unit, and each of its components is a name or a pattern. The search reads the entries of each directory on the way, enters only a directory (never a symbolic link), compares the names with the case of ASCII letters ignored, and matches an entry of each type with the last component. A unit with an entry at a protected path is refused with `protected_child`, and the report names that entry; a directory on the way that cannot be read completely, or a search that passes its bound of 4,096 directories, refuses the unit with `protected_child_unknown`. A release of Mix in `_build/ENV/rel` can hold a generated Erlang cookie and the earlier versions that an upgrade needs, which a new build does not make again, and `_build/PROFILE/lib/DEP/src` holds dependency sources with no Git data. The other protected paths hold data that no tool of the project makes again: the project configuration `config.toml` of Pixi; the sessions, the application cache pool, and the HTTP cache of Symfony in `var/cache/ENV`; the export passwords and keys in `.godot/export_credentials.cfg`; the lock files of a synthesis or of a reader of the AWS CDK, which show a process that runs now; the records and the token of a dev mode session of the Serverless Framework in `.serverless/dev`; a profile of `use flake` or of `use nix` of nix-direnv in `.direnv` (`flake-profile*` and `nix-profile*`), which is a garbage collector root of Nix; and the data of the services of devenv in `.devenv/state`, for example a PostgreSQL database.
- A symbolic link below a unit is removed and never followed (revision `r3`, "Manual eviction" below). A package of a path repository of Composer in `vendor`, an entry of `renv/library` that links into the cache of renv, and a provider of `.terraform/providers` that links into the plugin cache of Terraform are such links: their targets stay.
- One directory is never in two units. The walk reads a project directory before the directories below it, so the units of a project come before the units of a project in one of its leading names, for example `P/var` or `P/project`. A unit that holds or is in an earlier unit, of the same project or of a project above it, is refused with `overlaps_unit`, and the report names the layout of the earlier unit; only the earlier unit has the checks and is measured. A directory that is already a unit of a project above it, is not listed again when the project in it gives the directory the same layout. When it gives the directory another layout, for example `P/var/cache` of `symfony-var-cache` for a user-configured `cache` of the project `P/var`, both claims are refused with `overlaps_unit`, so that the checks of neither layout alone permit a removal, and the check before a step refuses a unit with such a second claim.
- The walk never enters a directory of the skip list `.git`, `.hg`, `.jj`, `.svn`, and `.cache` (the comparison ignores the case of ASCII letters), or a unit. A unit thus holds its nested generated directories, for example a nested `node_modules`. A layout of the table whose directory is exactly `.cache` can make the `.cache` of a project a unit, only when its project marker is present: with no marker, the `.cache` is not listed, also for a distinctive layout, and the walk does not enter it. A layout of the configuration cannot name `.cache`. `gatsby-cache` is the one layout of `.cache` of the table: only a `.cache` beside a file `gatsby-config.*` with `default-html.js` in it is a unit, and a cache of another tool in `.cache` is not a unit.
- The units of `swiftpm-build` and `xcode-project-derived-data` have the exception for the checkouts of Swift Package Manager of section 6. The pins of `.build` are in `Package.resolved` beside `Package.swift`. The checkouts of a `DerivedData` directory of a project are in `SourcePackages/checkouts`; the pins are those of `Package.swift` beside it, else of the one workspace beside it, else of the one project beside it. With two workspaces, or no workspace and two projects, no pins apply, and each repository refuses the unit.

**Unmarked directories:** A manual plan with `--allow-unmarked` (owner decision of 2026-11-23) accepts a distinctive directory with no project marker for exactly these layouts: `python-venv` (`.venv`), `mypy-cache`, `pytest-cache`, `ruff-cache`, `tox`, `gradle-project-cache`, `next-build`, `astro`, `svelte-kit`, `parcel-cache`, and, from revision r11 (owner decision of 2026-11-30), `node-modules`, `pycache` (`__pycache__`), `nox`, and `turbo-cache`, and, from revision r12 (backlog task RULE-05), `cargo-target` with its content signature only (see "Content signature" below). An environment or a cache of a tool at the root of a directory with no project file, for example `.venv` with `pyvenv.cfg` in a directory of scripts, is otherwise `project_marker_missing`. `.build`, `DerivedData`, and each other generic name have no unmarked units. Such a unit has the layout name of its layout with `+unmarked`, for example `python-venv+unmarked`, and its report has the evidence `project_marker_absent_allowed`; the plan target binds that layout name, and the report and the plan show it. Each other check applies unchanged: the inner marker (for example `pyvenv.cfg`), Git ignore and an index with no path in the unit, the repository check, the use check, the producer evidence, the project activity, the catalog of protected file locations, the user exclusions, and the check before a step. A directory with a project marker of a layout of its directory keeps that layout. An unmarked layout name permits at most a manual mode in each lifecycle state, as `user-configured`: the declaration check refuses the state "Automatic eviction validated" for a layout name that ends with `+unmarked`, and each place that asks whether a layout permits a mode applies that limit. The discovery for an automatic eviction never examines this rule, so no automatic plan binds such a unit. Without the option, the behavior is unchanged. `clean inspect --allow-unmarked` shows these units.

**Names that stay outside the rule:** Each of these names has no layout, so no unit of this rule has it, and the validation of the configuration refuses a user-configured layout with a name at any position of its directory that is `zig-out`, `deps`, `vendor`, `tmp`, `_build`, `_opam`, `.hypothesis`, `.terragrunt-cache`, `.terraform`, `.wrangler`, `Saved`, or `UserSettings`, because a removal can lose data that no tool makes again, and a pattern name that can match one of them ([POLICY_SPEC.md](POLICY_SPEC.md) section 3):

| Name | Reason |
| --- | --- |
| `zig-out` | It is the install output of Zig, not a cache: it can hold programs and libraries that a person runs or links from it |
| `deps` of Mix | It holds the dependency sources. An edited Hex package there has no Git data that a check can examine, so its loss cannot be detected |
| `_build` beside `rebar.config` | Rebar3 puts dependency sources in `_build/PROFILE/lib`, with no Git data |
| `vendor/cache` | `bundle cache` puts gems there on purpose for an install with no network, and a gem from a source that is not available now cannot be downloaded again |
| The other entries of `tmp` of Rails | They hold process identifier files, sockets, and, in development, the local secret key base |
| `vendor` of Go | `go mod vendor` output is frequently committed or patched by hand, and the reference has no layout for it. A `vendor` beside `go.mod` and with no `composer.json` is an ordinary directory; only `vendor` of Composer is a layout (`composer-vendor`) |
| `.build` with no `Package.swift`, and `DerivedData` with no project marker | The reference matches these names alone; this rule needs a project marker for each name |
| `target` of Cargo outside the workspace (`CARGO_TARGET_DIR` or `build.target-dir`) | Only a `target` beside `Cargo.toml` is found. A target directory at another location can be shared by more than one workspace |
| `.bsp` | It holds the small connection files of the build servers of sbt, Bloop, and Mill, which several tools write and which editors read to find a server. It is not a cache |
| `project/project` of sbt | It is the build of the meta-build and holds source files. Its `target` has three names, which a layout cannot express |
| `Carthage/Checkouts` | It holds the sources of the dependencies, which can be Git submodules that a person changes |
| The other entries of `.terraform` | `terraform.tfstate` holds the backend configuration with the authentication parameters that a person gave to `terraform init`, and `environment` holds the selected workspace: a removal can make the next command use the workspace `default` |
| `.terragrunt-cache` | A unit with a local backend keeps `terraform.tfstate` in a copy of the module at a depth that no protected path can express, so a removal can lose state |
| The other entries of `.yarn` | `releases`, `plugins`, `patches`, `sdks`, and `versions` are files of the project that the repository keeps |
| `.nx/installation` | It holds the pinned installation of Nx that `nx init` makes, which is a file of the project |
| `.wrangler/state` | It holds the local data of the bindings (D1, KV, R2, Durable Objects, and queues), which no build makes again |
| The other entries of `.vercel` | They link the project to a project of Vercel, which needs `vercel link` and a login again |
| The other entries of `.angular` | Only `cache` is documented as a cache |
| `artifacts/publish` and `artifacts/package` of .NET | They hold the published applications and the packages that a person ships, which a later build can make only from the same sources and versions |
| `var/log` and the other entries of `var` of Symfony | They hold logs and, for example, SQLite databases of the application |
| `bootstrap/cache`, `storage/framework/cache`, and `storage/framework/views` of Laravel | The skeleton commits a `.gitignore` in each of them, so the index check refuses each unit, and a unit of their children only is not a layout of this build |
| `public` of Hugo | It is the site that a person publishes, with no file that shows that Hugo made it, and a deployment can keep a repository in it |
| `_site` of Jekyll and of Eleventy | Neither tool writes a file at a fixed path in it, so no inner marker shows that the tool made it |
| `.sass-cache` | Ruby Sass writes it in the working directory of the process, so no project marker is reliable |
| `.hypothesis` | Its example database in `examples` keeps the failing examples of earlier runs on purpose, which a new run finds again only by chance |
| `*.egg-info` of a project with the src layout, in `src` | setuptools writes the directory in `src` when the package directory is `src`, and the project files are in the directory above it. A project marker is in the directory that holds the unit, so the layout cannot express that marker |
| `.vuepress/.cache` | Its last name is `.cache`, a name of the skip list. `.vuepress/.temp` and `.vuepress/dist` are layouts |
| `.nitro` at the root of a project | The current default build directory of Nitro is `node_modules/.nitro`, which `node_modules` holds; a `.nitro` at the root of the project is an option of the configuration, which the rule does not read |
| `.quasar` | The documentation of Quasar names only the generated file `.quasar/tsconfig.json` of a TypeScript project, and does not say that the directory holds nothing else |
| `__pypackages__` | PEP 582 is rejected, only PDM makes the directory, and the name of its layer directory is not documented |
| `_opam` | A local switch keeps pins, pinned sources, and options in `_opam/.opam-switch` that the files `*.opam` do not record |
| `UserSettings` and `Obj` of Unity | `UserSettings` holds the preferences and the editor layout of a person; no documentation of Unity names `Obj` as generated |
| `Saved` and `Binaries` of Unreal Engine | `Saved` holds autosaves and the configuration of a person; `Binaries` of a project with no `Source` can hold prebuilt binaries that no build makes again |
| `build` of a Gradle subproject with no build file of its own | The directory is a subproject only when `settings.gradle` or `settings.gradle.kts` of an ancestor declares it, and that needs an evaluation of a Gradle script, which the rule does not run. A user-configured layout can name it |

**Content signature:** A layout can have a content signature in place of the project marker, for a manual plan with `--allow-unmarked` only (backlog task `RULE-05`, decision of 2026-11-30). Only `cargo-target` has one. A directory `target` with no project marker of a layout of its directory and with a regular file `CACHEDIR.TAG` is a unit of `cargo-target+unmarked`. The unit passes only when the first 43 bytes of `CACHEDIR.TAG` are `Signature: 8a477f597d28d172789f06886806bc55` (the cache directory tag) and the name of each entry of the unit is one of the internal entries of Cargo: `CACHEDIR.TAG`, `.rustc_info.json`, `.future-incompat-report.json`, `debug`, `release`, `doc`, `package`, `tmp`, or a name of a target triple that matches `*-apple-*`, `*-unknown-*`, `*-linux-*`, `*-windows-*`, or `wasm32-*`. Otherwise the unit is refused with `content_signature_mismatch`, and a unit with more entries than the bound of a directory listing is refused with `unit_not_readable`. A directory `target` with no `CACHEDIR.TAG` stays an ordinary directory. The check before each step reads the signature again. Each other check of an unmarked unit applies unchanged. A custom profile directory of Cargo (for example `target/profiling`) is not an internal entry, so such a unit is refused.

**Layouts of revision `r16`:** Revision `r16` (backlog task `RULE-04`, the Elixir family and the native build tools) adds `mix-cover`, `clangd-index`, and `ccls-cache`. `clangd-index` has a generic name, because its first name is `.cache`: with no marker, the directory is ordinary. The source check of 2026-12-05 read the source of each producer: Elixir commit `e420b099a498` (`lib/mix/lib/mix/tasks/test.coverage.ex`: the default `:output` of the coverage tool of Mix is `cover`, with the files `*.coverdata` and the HTML report); clangd in LLVM commit `1b71011252a2` (`clang-tools-extra/clangd/index/BackgroundIndexStorage.cpp`: the shards of the background index are in `.cache/clangd/index` at the root of the compilation database, which is the directory of `compile_commands.json` or `compile_flags.txt`, or the parent of a `build` directory with `compile_commands.json`); and ccls commit `626805aedfac` (`src/config.hh`: the default cache directory `.ccls-cache` relative to the project root). `cover` is a generic name, so a directory `cover` with no `mix.exs` beside it is not listed. `.cache/clangd/index` is a unit only with its project marker, as each layout below `.cache`; the other entries of `.cache` stay. A running language server keeps the index open; the use check refuses the unit while the server has a file of it open.

**Layouts of revision `r15`:** Revision `r15` (backlog task `RULE-04`, the documentation generators) adds `jekyll-site`, `mdbook-output`, and `quarto-scratch`. The source check of 2026-12-05 read the source of each producer: Jekyll commit `97c3bdc822df` (`lib/jekyll/configuration.rb`: the default `destination` is `_site` in the site directory, and `keep_files` keeps `.git` and `.svn` in it, which the repository check refuses); mdBook commit `9392ef3b8aae` (`crates/mdbook-core/src/config.rs`: the default `build-dir` is `book` beside `book.toml`); and Quarto commit `9645858036b8` (`src/project/project-scratch.ts`: the scratch directory `.quarto` of a project, which `src/project/project-gitignore.ts` adds to `.gitignore`). `book` is a generic name, so a directory `book` with no `book.toml` beside it is not listed. A `build-dir` or a `destination` of the configuration is not read. The frozen results `_freeze` of Quarto are not a unit: a removal can need each computation to run again, and some cannot run again.

**Layouts of revision `r14`:** Revision `r14` (backlog task `RULE-04`, the JVM family) adds `scala-cli-build`, `clojure-cpcache`, and `shadow-cljs-cache`. The source check of 2026-12-05 read the source of each producer: Scala CLI commit `42ccd7813705` (`SharedWorkspaceOptions.scala`: the workspace directory, where `.scala-build` is written); the Clojure CLI installer, commit `09ff71f800a0` (`src/main/resources/clojure/install/clojure`: in a directory with `deps.edn` that it can write, the classpath cache is `.cpcache`); and shadow-cljs commit `edd727a39753` (`src/main/shadow/cljs/devtools/config.clj`: the default `:cache-root` is `.shadow-cljs`, and a user configuration is `~/.shadow-cljs/config.edn`, so a unit with `config.edn` is refused). No producer writes a file in its directory that the layout can use as evidence, so each layout relies on its project marker and on Git.

**Layouts of revision `r13`:** Revision `r13` (backlog task `RULE-04`, the Python family) adds `coverage-html`, `pdm-build`, and `pyre`. The source check of 2026-12-05 read the source of each producer: coverage.py commit `8630005093b2` (`coverage/config.py`: the default `html_dir` is `htmlcov`; `coverage/html.py`: the report writes `status.json` in the directory, and a `.gitignore` of `*` only in a directory that was empty, so the layout does not use that file as evidence); pdm-backend commit `49fc8db6c1c1` (`src/pdm/backend/base.py`: the build context uses `.pdm-build` in the project and excludes it from each archive); and Pyre commit `d5614e0a75f5` (`client/find_directories.py`: the log directory `.pyre` beside the nearest `.pyre_configuration`). `.pdm-build` and `.pyre` have no file that their producer always writes, so they rely on their project marker and on Git. A running Pyre server keeps its socket and logs in `.pyre`; the use check refuses the unit while the server has a file of it open.

**Revision `r12`:** Revision `r12` (backlog task `RULE-05`) adds the unmarked layout name `cargo-target+unmarked` with the content signature above and the `confined` hard-link policy of `cargo-target`. It adds no layout.

**Revision `r11`:** Revision `r11` (backlog task `RULE-25`) adds the unmarked layout names `node-modules+unmarked`, `pycache+unmarked`, `nox+unmarked`, and `turbo-cache+unmarked` for a manual plan with `--allow-unmarked` (owner decision of 2026-11-30). An unmarked unit of `node-modules` or `nox` keeps the refuse hard-link policy of each unmarked layout. It adds no layout.

**Revision `r10`:** Revision `r10` (backlog task `EXE-05`) gives the layouts `node-modules`, `python-venv`, `python-venv-plain`, `tox`, `nox`, and `pixi` the `shared` hard-link policy (section 6, "Hard links in a unit"). It adds no layout.

**Layouts of revision `r9`:** Revision `r9` (backlog task `RULE-03`) adds `wxt-output`, `vitepress-cache`, `vitepress-dist`, `vuepress-temp`, `vuepress-dist`, `expo`, `wxt`, `bower-components`, `rollup-typescript-cache`, `react-router-types`, and `nyc-output`. The documentation check of 2026-12-02 read the documentation and, where the documentation names no file, the source of each producer: the site configuration reference of VitePress ([VitePress: site config][vitepress-config]); the configuration reference and guide of VuePress 2 ([VuePress: config][vuepress-config]); the page of Expo CLI on the `.expo` directory, and its source, which writes `README.md` ([Expo: Expo CLI][expo-cli]); the project structure of WXT ([WXT: project structure][wxt-structure]); the configuration specification of Bower ([Bower: configuration][bower-config]); the options of the TypeScript plugin of Rollup, whose `cacheDir` is `.rollup.cache` with `incremental` or `composite` ([Rollup: TypeScript plugin][rollup-typescript]); the type safety pages of React Router, which say to ignore `.react-router` in Git ([React Router: type safety][react-router-types]); and the options of nyc, whose `temp-dir` is `.nyc_output` ([nyc: README][nyc-readme]). Only `.expo` has a file that its producer always writes; the other layouts rely on their project marker and on Git. The report of `CLN-15` was not available for this revision.

**Residual risks of the generic names:** A layout with a generic name relies on its project marker, on Git, and on the other checks. A directory such as `dist` or `bin` can still hold a file that a person put there on purpose and that Git ignores: the checks cannot tell it from a generated file, and the report gives the consequence of the layout. `target` of Cargo and of sbt, `build` of Gradle and of Flutter, and `artifacts/bin` of .NET can hold a release program or an application package that a person did not copy to another location. `build` beside `pyproject.toml` can belong to a build back end other than setuptools. `build` of CMake keeps the cache options that a person gave only on a command line. `vendor` of Composer and `var/cache` of Symfony can hold a change that a person made by hand. `artifacts/bin` and `artifacts/obj` rely on `Directory.Build.props` only: the layout does not read the file, so it does not see whether the artifacts output is on. `site` of MkDocs keeps the hidden entries that a person put there across builds. `.output` of WXT holds the packages of a browser extension that `wxt zip` makes, which a person can submit to a store from there. `bower_components` can hold a component that a person changed in place, and Bower writes no file that shows the change. A language server, such as ElixirLS, Lexical, Expert, or Metals, can write its directory from a process whose working directory is not in the project, which the producer evidence does not see. A `target` directory that the configuration of another workspace names as its target directory is not exclusive to the workspace beside it; its removal costs only a build. A build daemon, such as the Gradle daemon, the Kotlin daemon, or the MSBuild and `dotnet build-server` nodes, keeps its working directory outside the project, so the producer evidence does not see it; only the use check sees it, and only while it has a file of the unit open, maps one, or names it in an argument. `Library` of Unity holds `PackageCache`, which the next open downloads again from a registry or a Git source, and the reimport of a large project can take hours. `DerivedDataCache` of Unreal Engine is made again at each load, so the loads are slow until then. `public` of Gatsby is the site that a person can publish from it. A `*.egg-info` directory of a legacy install in development mode (`setup.py develop`) is the metadata of the installed package, so the package has no metadata until the next install. The evidence of an own ignore file relies on the rule `*` of the producer: a file that a person puts in such a directory is ignored by that rule, so Git does not show it. Each of these is a residual risk of the revision, and a manual mode shows it before the approval.

**Cargo output:** The layout `cargo-target` takes the place of the rule `cargo.build-output`, which is retired (section 10). One rule with layouts gives each generated directory of a project the same walk, the same checks, the same budget, and one report, and `cargo.build-output` had no implementation. The identity `cargo.build-output` stays reserved and is never used for another rule.

**User-configured layouts:** The table `[[cleanup.projects.layouts]]` ([POLICY_SPEC.md](POLICY_SPEC.md) section 3) supplies more layouts as parameters of this rule (owner decision of 2026-11-22). A user-configured layout is not a rule and adds no rule identity:

- Its directory has one, two, or three names, and its first name can be a pattern, as for a layout of the table; a pattern needs a literal part of two or more characters that is not only `.`, so `*` and `*.*` are refused, and a pattern that can match a name of the skip list, a name that stays outside the rule, or a protected name of the home directory is refused. Its first name can be the first name of a layout of the table (owner decision of 2026-11-23), for example `build` beside `CMakeLists.txt` or `target` beside `build.sbt`, but no name at any position that stays outside the rule, so `infra/.terraform` is refused. A marker whose first name can be the first name of the directory, such as `build/` for `build`, is refused: the marker would be the unit or in it, and the name alone would be sufficient. Each layout of the table comes before it: a layout of the table whose marker is present gives the unit, and a unit that is, holds, or is in an earlier unit of the project is refused with `overlaps_unit`. Two user-configured layouts can also overlap, for example `gen` and `gen/cache`; the same rule applies.
- Each one has the layout name `user-configured`. Its lifecycle state is a constant of the source, as for each other layout, and it is `proposed` in this build; a promotion of `user-configured` validates the mechanism, not each layout of a configuration.
- It is for a manual mode only: no lifecycle state lets `user-configured` permit `automatic_eviction`. The declaration check refuses the state "Automatic eviction validated" for it, and each place that asks whether a layout permits a mode applies that limit (the registry, the discovery, the readiness of a candidate, the controller, the authority checks, and the `evict` mode). An automatic plan can thus never bind a unit of a user-configured layout.
- Each check of this section applies unchanged: the project marker, the inner marker, the protected paths, Git ignore and an index with no path in the unit, the repository check, the use check, the producer evidence, the project activity, the catalog of protected file locations, and the user exclusions. A user-configured layout has no exception for the checkouts of Swift Package Manager, has no unmarked units, and its name is generic. A marker that ends with `/` is a directory; each other marker is a regular file. A marker can be a path in a subdirectory, as for a layout of the table.
- The report gives no regeneration command for it: the consequence of a removal is not known to Svalnir.
- When the table gives `quiet_period`, the project activity of its units uses that period in place of `[cleanup.projects].quiet_period`.

**Approved roots:** The declaration has one root of the base `user_selected` for each directory of the table, as a hint; the root resolution of the declarations gives such a root no path (section 3). The approved root of a unit of a manual plan is the root of the request whose walk found the unit: a search root or a project root. The discovery binds that root as it binds a root of a declaration (section 4): its device and inode, its volume, and its mount generation, with an identity that is a digest of these values and of its path. The plan target binds the root and the unit relative to it, for each layout and also for `user-configured`, whose directory is known only from the configuration. The coordinator gives the executor the roots that the sealed plan binds, so a root that was replaced or mounted again after the plan is not the approved root of the step.

**Manual eviction:** The discovery for a manual eviction runs the walk and each check of the inspection on the roots of the request, with no measurement in the walk. A unit that passes each check is then measured with the measurement of the other rules (section 7), which refuses a Git repository at each depth, except a clean checkout or mirror of Swift Package Manager of the layouts `swiftpm-build` and `xcode-project-derived-data` that the check with pins admits (revision `r5`, section 6), a hard-linked file (except a file of a `cargo-target` unit with each of its names in the unit, revision `r8`, section 6, "Hard links in a unit"), an entry on another device, and an object that the rule does not support. A symbolic link below a unit is supported from revision `r3`: the measurement does not follow it, and the executor removes the link and not its target. The predicates of section 6 for a unit:

- Predicate 1 (layout): the project marker, the inner marker, the project file, and no protected child of the layout. For a unit of an unmarked layout name, the request allowed the absence of the project marker (`--allow-unmarked`), and the other parts apply.
- Predicate 2 (identity): the unit and each directory on its way have the user as owner and are on the device of the root.
- Predicate 4 (regenerable): Git ignores the unit, Git ignores neither the project directory nor a directory between the work tree and the project, and the index has no path in the unit.
- Predicate 5 (age and inactivity): the newest modification or status change of the unit and of each object below it is at least the minimum age of the declaration (7 days) before the time of the discovery, and the project activity is `quiet`. With `--include-active`, the state `active` is also accepted; the minimum age stays. A `busy` project never gives a candidate. A recent activity blocks the candidate with `retention_not_elapsed`, and an activity that is not known blocks it with `activity_unknown`.
- Predicate 6 (protocols): the producer evidence and the use check of "Admission" gave a result that permits the unit. The discovery for an eviction makes the use check again with one inventory for all its roots (section 6).
- Predicate 7 (exclusions): the catalog of protected file locations, the hard exclusions, and the user exclusions.
- Predicate 8 (charge): a complete measurement within the candidate ceiling of the declaration.

Each refusal of the inspection is a skipped unit of the discovery with a reason of section 13: for example `not_ignored` and `tracked_files` give `not_regenerable`, `ignored_by_a_rule_of_a_parent_directory` gives `regenerability_unknown`, `repository_between_project_and_unit` gives `protected_data`, `no_repository` gives `regenerability_unknown`, `protected_child` gives `protected_data`, `project_marker_missing` gives `unsupported_layout`, and `producer_active` and `project_busy` give `active_producer`. `--min-size SIZE` only filters: a candidate whose estimate is smaller than the size is not given to the plan builder, and the result names it. The rule is never examined for an automatic eviction or for a discovery of known candidates, whatever its lifecycle state: the discovery leaves it out, its roots are never approved roots of an automatic operation, and the declaration has no automatic mode. A test build gives the rule at most `manual_action_validated`.

**Check before a step:** Immediately before the step of each unit, after the producer reading and the use check ([ACTION_CONTRACTS.md](ACTION_CONTRACTS.md) section 7), the coordinator makes these checks of the unit again: the project directory still has the project marker of the layout that the sealed plan binds, with no earlier layout of the same directory whose marker is now present (`unit_layout_changed`); for `user-configured`, the first layout of the configuration of the directory whose marker is present must be a layout whose checks pass, so a unit that one layout of the configuration refuses does not pass with the checks of a later one (`unit_layout_changed`) (the plan binds the layout name only, so when the marker of the layout of the plan is gone and a later layout of the configuration has its marker now, the check uses that later layout); no unit of a project above it or of an earlier directory of its project is, holds, or is in it, as "Layouts" above states (`overlaps_unit`); or, for an unmarked layout name, still has no marker of a layout of the directory (`unit_layout_changed`); the unit still has its inner marker and the project its project file (`unsupported_layout`); the unit has no entry at a protected path of the layout (`protected_child`); the directories on the way and the unit are directories of the user on one device, and no directory on the way has a `.git` entry (`unit_path_not_plain`, `unit_symbolic_link`, `unit_owner`, `unit_device`, `repository_between_project_and_unit`); and no build process of the user works in the project (`producer_active`). For a layout that permits the evidence of an own ignore file ("Version-control evidence" below), the check runs the Git queries of the inspection again with the Git executable that passes the checks, because that evidence depends on the entries of the unit: a unit that the ignore rules above it ignore passes with no own file, and a unit that its own file ignores needs the file, no path in the index, and no untracked entry that Git does not ignore. A refusal gives `not_ignored`, `ignored_by_a_rule_of_a_parent_directory`, `tracked_files`, or `no_repository`; a query that fails or is cut, or no executable, gives `version_control_unknown`. A build process above the project gives `build_process_above_project`, and an inventory that is not complete or not current gives `activity_unknown`. A unit of `user-configured` is checked with the layouts of the configuration in effect of the coordinator; a layout that the configuration no longer has gives `unit_layout_unknown`. A unit that is gone at the check has the result `AlreadyAbsent` with no call, as a target that the executor finds absent, and it is not a skipped target. A unit that is no longer a directory is refused with `unit_not_directory`. A refusal skips the target with no call and releases its charge; a check whose evidence is not known has the family `evidence`, and each other refusal the family `eligibility`. From revision `r6`, when `[cleanup.projects].paseo_agents` is on, the check also asks Paseo again, outside the authority lock. The coordinator of the agent and a transient coordinator of a client make this check. The call is made only for a unit that is present and that passed the other checks, and at most once for each unit (each file target). The project root of this check is the nearest directory from the project directory upward, with the project directory included and the approved root as the limit, that has a `.git` entry (a file or a directory, read with `lstat`); with none, it is the project directory. A `.git` entry whose metadata cannot be read for a cause other than its absence makes the result not known, with the reason `project_root_unknown` and the family `evidence`. A `running` or `initializing` agent whose working directory is the project root or below it refuses the unit with `agent_running` (family `eligibility`). A listing that fails makes the result not known, with the reason of the failure of section 6 and the family `evidence`. With the source off, the check has no effect. For each other layout, the Git evidence and the other sources of the project activity are not read again at the step: the plan has a short lifetime, the use check sees a process in the unit, and the executor examines each entry again during the removal.

**Version-control evidence:** A unit is a candidate of the manual mode only when Git ignores it and the index of its repository has no path in it. The repository is the nearest directory from the project directory up to the search root with `.git`: a directory with the user as owner, or a file of at most 4 KiB that names a Git directory on a local filesystem, as for a linked worktree. A `.git` that is a symbolic link is not followed. A project with no repository below the search root has no evidence and is not a candidate (`no_repository`), also when its repository is above the search root. The evidence must be about the unit. An ignore rule can name a directory that holds the unit, for example `/external/`, and that is no evidence that the unit is generated. So when Git ignores the unit, the inspection asks Git about the project directory and each directory above it, up to the work tree, and a unit of a project in an ignored directory is refused with `ignored_by_a_rule_of_a_parent_directory`. A directory between the project and the unit is a part of the layout, and Git is not asked about it. For a unit of more than one name, a directory between the project and the unit that has a `.git` entry is a different project, for which the repository of the project gives no evidence, and the unit is refused with `repository_between_project_and_unit`. Revision `r7` added the query about the project directory and the directories above it and the two refusals `ignored_by_a_rule_of_a_parent_directory` and `repository_between_project_and_unit`. Revision `r8` gives the layout `cargo-target` the `confined` hard-link policy (section 6, "Hard links in a unit"); each other layout has `refuse`.

The inspection asks Git, because Git owns the semantics of the ignore files of each level, the sparse index, and the split index. It runs two built-in commands of one executable that it verifies, each with a fixed argument list: `ls-files -z --cached -- ':(literal)PATH'` (a path in the unit is tracked, `tracked_files`) and `check-ignore -q --no-index -- PATH` (exit 0 is ignored; exit 1 is `not_ignored`). Each path that `check-ignore` gets starts with `./`, so Git does not read a name that starts with `:` as pathspec magic. The query about the project directory and the directories above it is `check-ignore --no-index` with each such directory as a path, where exit 1 shows that Git ignores none of them. The executable is `/Library/Developer/CommandLineTools/usr/bin/git` when its resolved file, and each directory above it, has the superuser as owner and permits no write by the group or by others; the check reads the owner and the mode bits, not access control lists or file flags. The shim `/usr/bin/git`, the Git of Xcode (`/Applications` permits a write by the `admin` group on a standard host), and a Git of Homebrew are not used. The process starts with an empty environment and fixed variables (no system or global configuration file, no terminal prompt, no optional lock, no lazy fetch, no replacement object), with the Git directory and the work tree as explicit arguments, and with `--no-optional-locks`, `core.fsmonitor=false`, and `core.hooksPath=/dev/null` on the command line, which have precedence over the configuration of the repository. A key `protocol.NAME.allow` of the repository has precedence over `protocol.allow`, so the variable `GIT_ALLOW_PROTOCOL` with a list that names no protocol is the control that permits no transport, also for a lazy fetch of a partial clone; Git then ignores each `protocol.*` key. Git has that variable since 2.6.1; `GIT_NO_LAZY_FETCH` has an effect only from the releases of May 2024 (2.45.1, and 2.39.4 to 2.44.1), so in an older Git a lazy fetch starts and fails at the transport. The process runs in a process group of its own; at the deadline, or when a child of Git keeps the output open after the deadline, the whole group is stopped, and a read error of the output is a failure, never an empty output. Neither command runs a hook, writes the index, reads the content of a work-tree file, or runs a filter. Each query has a deadline of 10 seconds and an output bound; a query that fails gives `version_control_unknown`, and with no executable that passes the checks each unit has that result. With no `HOME` and no global configuration, the global ignore file of the user (`core.excludesFile` or `~/.config/git/ignore`) is not read, so a directory that only that file ignores is `not_ignored`, the safe failure. The Xcode path fails the check on a standard host, because `/Applications` permits a write by the `admin` group, so a host with Xcode and no command-line tools has no Git evidence; that is also the safe failure. A file that the last commit has and that the index does not have (a staged removal) is not seen.

**Own ignore file:** Pixi, ElixirLS, Lexical, and Expert write a file `.gitignore` at the top of their directory whose first rule is `*`. Git then ignores each entry of the directory, but not the directory itself, so `check-ignore` gives exit 1 for the unit. A layout of the table that permits this evidence (`pixi`, `elixir-ls`, `lexical`, and `expert`; no layout of the configuration permits it) then has the evidence `ignored` with the basis `own_ignore_file` only when all of these are true:

1. The unit has a regular file `.gitignore` at its top, not a symbolic link, of at most 4 KiB, whose first line that is not empty and is not a comment (a line that starts with `#`) is exactly `*`.
2. The index has no path in the unit (the query `ls-files --cached` above).
3. Git reports no untracked entry in the unit that it does not ignore: the query `ls-files -z --others --exclude-standard -- ':(literal)PATH'`, with the environment, the deadline, and the output bound of the other queries, gives an empty output.

Else the evidence is `not_ignored`, or `version_control_unknown` when a query fails. A unit that the ignore rules of a level above it ignore has the basis `ignore_rules`. The third query reads the names in the directories of the unit that Git does not ignore, so with the rule `*` it reads only the top of the unit; it reads no content of a work-tree file other than the ignore files. Pixi writes `*` and then `!config.toml`: Git does not ignore `config.toml`, which a person writes, so the third query lists it, and the protected path `config.toml` of `pixi` refuses such a unit before the Git queries. The check before a step runs these queries again ("Check before a step" above).

**Admission:** A build or package-manager process of the user (for example `node`, `pnpm`, `python3`, `uv`, `pod`, `cargo`, `java` for Gradle, Maven, sbt, and Mill, `beam.smp` for Mix and the language servers of Elixir, `dotnet`, `swift-build`, `zig`, `dart`, `flutter`, `cmake`, `ninja`, `carthage`, `Godot`, `Unity`, `UnrealEditor`, `UE4Editor`, `UnrealBuildTool`, `stack`, `cabal`, `ghc` and each name that starts with `ghc-`, `elm`, `dune`, `terraform`, `tofu`, `terragrunt`, `R`, `Rscript`, `php`, `composer`, `pixi`, `hugo`, `sam`, `serverless`, `workerd`, `direnv`, `devenv`, or `nix`; a name never makes a process a target) whose working directory is in the project directory blocks the unit (`producer_active`), and so does each process of the user whose executable is in the project directory, such as `.venv/bin/python`. The inventory reads the process table, the executable of each process of the user, and the working directory of each build process (`proc_pidinfo` with `PROC_PIDVNODEPATHINFO`). A build process whose working directory is above the project directory and in the same search root, such as `pnpm install -r` at the root of a monorepo, `make -C app`, or `npm --prefix app install`, makes the activity unknown (`build_process_above_project`), because its working directory does not show which project it writes. A blocking process blocks the unit also when the inventory is not complete. Only a complete inventory that is not older than the evidence expiry of the rule shows that no process blocks it; an inventory that is not complete, or whose age the clock cannot give, makes the activity unknown (`activity_unknown`), and the unit is not a candidate. The producer evidence does not see a process with a working directory above the search root or outside it that uses the unit (for example `npm --prefix` from the home directory), or a process that is not a build process, such as a language server of an editor. The use check of section 6 runs after the producer evidence, with one inventory for each search root, and sees such a process when it has a file of the unit open, maps a file of the unit, has its working directory in the unit, runs an executable from it, or names it in an argument: the unit is then refused with `unit_in_use`, and a unit whose use is not known is refused with `unit_use_unknown`. The report of the unit has the result of the check. A process that uses the unit in no such way at the time of the check is a residual risk of the revision. A process whose identity query the system denies is examined with the short query of its owner (`PROC_PIDT_SHORTBSDINFO`): a process of a different user is out of the scope, and a process of the user or with no owner makes the inventory not complete. The queries name a process by its identifier and do not compare its identity between them; an identifier that a process of a different user takes between the two owner queries makes the inventory drop the first process, a residual risk. The root of a search keeps the case of the names on the disk, so a root that the caller names as `code` matches the working directory `~/Code/app` that the kernel gives. The manual eviction also needs the minimum age of the declaration and the check before the step ("Manual eviction" and "Check before a step" above).

**Project activity:** The inspection assesses the project activity of section 6 ("Project activity") for each unit whose version-control evidence is `ignored`, with the work tree of its repository as the project root. The quiet period is `[cleanup.projects].quiet_period` ([POLICY_SPEC.md](POLICY_SPEC.md) section 3), 24 hours by default. The report of the unit has the state (`quiet`, `active`, or `busy`), the newest time and its source when they are known, the result of each source, the checkout rank of section 13 (`checkout_rank`: `rank` and `checkouts`, or `null`), and a stable reason; for a failed Paseo listing, the reason is the reason of the failure, for example `paseo_not_trusted`. The inspection reads the Git source one time for each Git directory. A `busy` project refuses the unit with `project_busy`. An `active` project does not refuse the unit in the inspection: the state is evidence for the selection, and a project with recent activity can still have a large directory that the user wants to see. The inspection reads the Paseo listing one time. The discovery for a manual eviction uses the state as a part of predicate 5: only a `quiet` project gives `satisfied`, or an `active` project with `--include-active` ("Manual eviction" above), or a checkout below the newest checkouts that a selection preset keeps (section 13, "Checkout rank").

**Unexplained directories:** `clean inspect --rule project.dependency-directory --unexplained` ([INTERFACES.md](INTERFACES.md) section 4) reports the large directories in the search roots that Git ignores and that no layout explains. It is the review input for new layouts, and it is a report: it gives no candidate and no authority, runs no producer tool, and changes no file. After the inspection, it walks each examined search root to find the work trees of Git repositories: it does not follow a symbolic link, does not enter a work tree that it found, enters at most 6 directories below the root, reads at most 50 000 directories, and examines at most 256 work trees. For each work tree, it runs one read-only query of the verified Git executable of this section, with the fixed environment: `git ls-files -z --others --ignored --exclude-standard --directory --no-empty-directory`, with an output bound of 1 MiB. Each ignored directory of the output that is not a unit of the inspection, is not inside a unit, and holds no unit, is measured: the allocated size of the directory and of each object below it, with no symbolic link followed, to 500 000 objects. A directory of at least the minimum size (`--min-size`, 200 MiB by default) is reported with its work tree, its size, whether the measurement is complete (an incomplete size is a lower bound), and the project markers of the layout catalog in the directory that holds it, by name. The report has the 256 largest directories, the number of the others, each work tree whose query failed with a stable reason (a reason of the Git query, `git_query_failed`, or `git_output_truncated`), and `complete`, which is false when a bound, the deadline of 120 seconds, or a cancellation stopped the walk, a query, or a measurement.

**Exclusions:** Source, project files, lockfiles, a committed or tracked generated directory, a directory that Git does not ignore, a directory with no project marker (except an unmarked directory of a manual plan, "Unmarked directories" above), a unit with an entry at a protected path of its layout, the names of the table "Names that stay outside the rule", and a symbolic link stay outside the rule. A unit that holds a Git repository at any depth, for example a dependency that a person cloned into `node_modules`, is refused with `repository_refused`, and no size is reported (section 6, "Repositories in a unit"). The catalog of protected file locations and the user exclusions apply to each unit and to each directory that the walk enters.

**Impact:** The next install, sync, or build makes the directory again; it can need a network, a registry that is still available, the install scripts of the packages, and the time of a full build. A package that a person installed by hand in an environment is not in the project files and is lost. The report gives the owner workflow and the consequence of each layout, for example the install command of the package manager; for a user-configured layout the consequence is not known.

**Required evidence:** Projects with each layout of the table and each package manager or build tool of the support matrix, a marker that is a pattern, a directory marker, a marker in a subdirectory, a directory of two and of three names, a pattern name, two layouts with the same directory (`target`, `build`, `_build`, `.output`, `.stack-work`, and `vendor` with `vendor/bundle`), a layout of `.cache` (a Gatsby site, with its `public`), a Unity project, an Unreal Engine project, a CLion project with a `cmake-build-*` directory beside `build`, a VitePress and a VuePress site in a `docs` directory with no `package.json`, an Expo project, a WXT extension with `.wxt` and `.output` beside a Nuxt or Nitro project marker, a Storybook build, a setuptools project with the flat layout and with the src layout, a unit with an own ignore file of each layout that permits that evidence, with no ignore rule above it, with a tracked file, and with an untracked entry that Git does not ignore, the unmarked directories of each layout that permits them, a protected path of each layout that has one, a project file of each layout that has one, a Yarn project with zero-install, a Composer project with a path repository, a Terraform module with a plugin cache, a renv library with links into the cache of renv, the checkouts of Swift Package Manager in `.build` and in `DerivedData`, monorepos with nested projects, a committed generated directory, ignore rules at each level and with negation, a sparse and a split index, linked worktrees, a build or a test that runs during the inspection, hard links and clones from a store, a Cargo `target` with hard links between the session directories of an incremental build and with a name of a linked file outside it, the work charge of large directories, and user-configured layouts with each check. The promotion of `user-configured` (section 15) records evidence for the mechanism and permits at most a manual mode.

### `simulator.devices`

**Purpose:** Show the simulator devices and runtimes of the user, which can use many gigabytes, with the commands of the owner tool that remove them.

Apple documents `xcrun simctl delete` and `xcrun simctl erase` for devices and `xcrun simctl runtime delete` for runtimes. A device has apps, data, and settings that a person made, so its removal is a decision of the user and not a regeneration: simulator contents stay outside each candidate (section 5).

**Roots:** The devices of the user in `~/Library/Developer/CoreSimulator/Devices` (layout `coresimulator-device`), and the runtime bundles in `/Library/Developer/CoreSimulator/Profiles/Runtimes` and in the mounted runtime volumes below `/Library/Developer/CoreSimulator/Volumes` (layout `coresimulator-runtime`, the base `producer_installation`). Each directory has the check of the local filesystem of section 4.

**Candidate:** None in this build. The inspection lists each directory whose name has the form of a device identity (at most 512, from at most 100 000 entries, and the list is marked as cut when a bound or a cancellation stops it), reads its `device.plist` (an XML property list with a root dictionary of scalar values, or the binary form, of at most 64 KiB, with the user as owner and one name), and reports the values `name`, `runtime`, `deviceType`, and `state` (1 is shut down, 3 is booted). A file that is absent, that does not name the identity of its directory, or that has another form gives `unsupported_layout`; a file that the system denies gives `device_plist_denied`, and a file that is not a plain file of the user or that changes during the read gives `device_plist_not_readable`. A device directory that is a symbolic link is not followed. The inspection measures each device for information. A device that `simctl clone` made shares its blocks with its source through APFS clones, so the allocated size is not a reclaim figure: the figure is the private allocated bytes of the device ([RESOURCE_MODEL.md](RESOURCE_MODEL.md) section 8), which count no block that the device shares with its source, and no figure when the volume does not report the private size. It lists the runtime bundles by name and does not measure them. Each location of runtime bundles has its result: `read`, `absent`, or refused with a reason (`location_not_directory` for a symbolic link, which is not followed, `location_not_local`, or `location_not_readable`), so an empty list is never a silent failure.

**Owner workflow:** For each device, `xcrun simctl delete UDID`, or `xcrun simctl erase UDID` to keep the device and remove its contents, after `xcrun simctl shutdown UDID` for a booted device; `xcrun simctl delete unavailable` for the devices whose runtime is not installed. For the runtimes, `xcrun simctl runtime list`, then `xcrun simctl runtime delete IDENTIFIER`. Svalnir runs no read-only query: `simctl list` starts the simulator service of the user, which is more than a read of the disk.

**Owner operations (revision `r2`).** Owner decision of 2026-11-30 (backlog task `RULE-11`): revision `r2` runs two of these commands as owner operations of section 9, "Rules with an owner operation". Svalnir runs no other `simctl` command (`erase`, `shutdown`, `runtime delete`, `list`).

- `xcrun simctl delete unavailable` (kind `prune`): the scope root is the device set of the user, `~/Library/Developer/CoreSimulator/Devices` (layout `coresimulator-device-set`), with the marker `device_set.plist`.
- `xcrun simctl delete UDID` (kind `clear`, so the plan needs `--include-clear`): the scope root is the directory of the one device that the user selects (`clean plan --mode owner --rule simulator.devices --device UDID`, layout `coresimulator-device`). The UDID is the name of that directory and has the fixed form of a device identity: 36 upper-case hexadecimal digits and hyphens in the groups 8-4-4-4-12. The command takes it from the scope root (the typed parameter `ROOT_NAME`), so no argument comes from the request. The device directory must be in a device set with the marker `device_set.plist`, and it must have the marker `device.plist`. The guard reads `device.plist` (the reader of the inspection above): the file must name the UDID of its directory and have the state 1 (shut down). A booted device, a device in another state, and a file that cannot be read refuse the plan; the coordinator reads the file again at admission and immediately before the step, so a device that booted after the plan is refused (`device_not_shut_down`). The coordinator also requires the scope root of a plan to be the default device set of the user, and the device directory of a plan of one device to be in it (`owner_scope_not_fixed_root`): `simctl` acts on that set, so a plan of another directory would examine one directory and act on another.

The plan is made from the device records: no lookup command runs. The executable is `/usr/bin/xcrun`, a Mach-O file of the sealed system volume, with each check of an owner executable. `xcrun` starts the `simctl` of the Xcode that `xcode-select` selects, and `simctl` asks the simulator service of the user (`com.apple.CoreSimulator.CoreSimulatorService`) to delete the devices. The binding covers `xcrun` only, and the service is not a process of the command, so each command has the bound `unbounded` and is manual only. A process `simctl` of the user makes the producer active. The executor measures the scope root before and after the command; after `delete UDID`, the device directory is absent. No host run examined the comparison of the main text of a suspended `xcrun`, the deletion by the service, or a device that boots during the command; a promotion record examines them.

**Documentation check.** Checked on 2026-12-02: Apple Developer Forums and Apple Community answers ([forum thread 837906][simctl-delete-unavailable], [Apple Community thread 256257121][simctl-delete-help]) give `delete unavailable` for the devices whose runtime is not installed and `delete UDID` for one device.

**Impact:** A deleted device loses its apps, data, and settings. A deleted runtime makes each device of that runtime unavailable and needs a new download to use again.

**Required evidence:** The `device.plist` of each supported Xcode version, devices that boot, clones and their shared blocks, runtimes in volumes and in bundles, and the result of the owner tool on each one.

### `container.build-cache`

**Purpose:** Attribute the storage of a container engine and show the owner command that removes its build cache.

On macOS a container engine runs its images, containers, volumes, and build cache in a virtual machine, and keeps them in one disk image. The build cache is not a set of files that Svalnir can see or measure: only the engine reports it (`docker buildx du`) and removes it (`docker builder prune`).

**Roots:** The documented disk image of each known engine below the home directory (the catalog of protected file locations does not protect `~/Library/Containers`, so the image is read; the object of a unit of this rule would be a regular file): `Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw` of Docker Desktop (layout `docker-desktop-disk`) and `.colima/_lima/colima/diffdisk` of Colima (layout `colima-disk`). A disk image at another location is not seen. These two paths are a first list from public knowledge of the engines and are not verified. The root of Docker Desktop is in `Library/Containers`, so it carries `needs_full_disk_access` (section 4): without Full Disk Access, the inspection does not read that image, and its result is refused with `access_not_granted`.

**Candidate:** None, now and in a later revision of this rule: the disk image is a VM disk with persistent volumes and the images in use (section 5), and it is never a unit. The inspection reads the metadata of the image only: its logical size, which is the size that the virtual machine sees, and its allocated size. A sparse image is much larger than its storage, so the inspection gives no reclaim figure. An image that is a symbolic link is not followed.

**Owner workflow:** `docker buildx du` to see the build cache, then `docker builder prune` to remove the build cache that no build uses now; it keeps images, containers, and volumes. `docker system prune --volumes` is not the workflow of this rule, because it removes volumes. The disk image becomes smaller only when the engine reclaims the free space. Svalnir runs neither command.

**Usage report of the engine (revision `r2`).** Owner decision of 2026-11-30 (backlog task `RULE-13`): an inspection of revision `r2` can add a report of the engine (`rules::owner_tools::engine`). It runs one fixed read query, `docker system df --format json`, and reports for the images, the containers, the volumes, and the build cache the totals, the number in use, the size, and the reclaimable size that the engine gives. Each figure has the source `container_engine`: it is a figure of the engine, which rounds it to a few significant digits, and not a measurement of Svalnir or a reclaim figure. The sizes in bytes come from the decimal units of the engine (`B`, `kB`, `MB`, `GB`, `TB`, `PB`); a size in another form has no figure in bytes, and its text stays.

- **Executable.** The first of `/opt/homebrew/bin/docker`, `/usr/local/bin/docker`, `~/.docker/bin/docker`, and `/Applications/Docker.app/Contents/Resources/bin/docker`, with its symbolic links resolved, that passes the trust rule of the owner-operation executables (section 9) with no relaxation: a regular Mach-O file whose owner is root or the user, with no write by the group or by others on it or on a directory above it. No path is found through `PATH`, and no interpreter is declared, so a script is not trusted. A file that fails the rule gives `tool_not_trusted`, and no command runs; with no file, `tool_not_installed`. `/Applications` permits a write by the group `admin`, so the tool of Docker Desktop fails the rule on a usual host.
- **Process.** The query starts as an owner command starts (section 9, [ACTION_CONTRACTS.md](ACTION_CONTRACTS.md) section 7): with the responsibility disclaim, so it gets no privacy (TCC) permission of Svalnir; suspended, in a process group of its own; and only after the main text of the suspended process is the bound Mach-O file (else `tool_not_trusted`). The environment has `HOME` and `PATH` (`/usr/bin:/bin:/usr/sbin:/sbin`) only, the working directory is the home directory, the standard input is empty, the standard error is read and discarded, and the output is read to 64 KiB. The query has a deadline of 5 seconds; at the deadline its process group is stopped (`query_timeout`). When the main process ends, each process that stays in its group is stopped before the main process is collected. The query starts no engine: a status other than 0 gives `engine_not_running`, which also covers a tool that cannot reach its engine for another cause, because the report does not read the error text. Output that is cut, that is not JSON lines of the expected form, or that has no line of a known type gives `output_malformed`; a line of another type is left out. A process that does not start or ends with a signal gives `query_failed`.
- **Residual risk.** The tool reads the configuration and the contexts of the user in `~/.docker` and can load its plug-ins, which the binding does not have. A context of the user can name an engine on another host: the query then makes a network connection, and the figures are those of that engine. A process of the tool that leaves its group can stay after the query. The query only reads, so a stop leaves no partial change.

No command and no screen of this build shows the report; the library function is `OwnerToolRules::inspect_container_with_engine`. **Documentation check.** Checked on 2026-12-02: [Docker: docker system df][docker-system-df] documents the command, the columns `TYPE`, `TOTAL`, `ACTIVE`, `SIZE`, and `RECLAIMABLE`, and the format `json`; the field names of the JSON lines (`Type`, `TotalCount`, `Active`, `Size`, `Reclaimable`) come from the reference page of the command in the source of the tool.

**Impact:** The next build makes each removed layer again and can need a network and the base images.

**Required evidence:** The disk image paths of each supported engine and version, the effect of the owner command on the allocated size of the image, and engines that keep the image at another location.

### `homebrew.cleanup`

**Purpose:** Show the old versions of the formulae of a Homebrew installation, which `brew cleanup` removes.

**Roots:** The Cellar of each documented Homebrew prefix, `/opt/homebrew` and `/usr/local` (the base `producer_installation`). The Cellar must be a directory on a local filesystem with the user as owner, as Homebrew installs it; a Cellar of another owner or that is a symbolic link is refused.

**Candidate:** None in this build. The inspection reads the names of the kegs `PREFIX/Cellar/FORMULA/VERSION` (at most 10 000 formulae and 64 kegs of each) and the link `PREFIX/opt/FORMULA`, which it reads and does not follow. The inspection reads at most 100 000 entries of one directory and stops at a cancellation; a formula with more kegs than it reads is listed as cut. For a formula with more than one keg it reports each keg, in this sequence of checks: a keg of another owner or on another filesystem than the Cellar is refused (`keg_owner`, `keg_device`); each keg of a formula with an entry in `PREFIX/var/homebrew/pinned` is `pinned`, the current one too; a pin entry that cannot be read (another error than an absent entry) refuses each keg (`pin_state_unknown`); with no link to a keg of the formula, each keg is `current_version_unknown`; the keg that `opt` links is `current`; a keg with an executable that a process of the user runs is `in_use`; with a process inventory that is not complete, an old keg has an unknown activity. Each other keg is an old version and is measured, with the private allocated bytes as the figure ([RESOURCE_MODEL.md](RESOURCE_MODEL.md) section 8), or with the allocated size as an upper estimate when the volume does not report the private size. The current keg, the Caskroom, taps, and the Homebrew repository are never a unit; the downloads are `homebrew.download-cache`.

**Owner workflow:** `brew cleanup --dry-run` to see what `brew cleanup` removes, then `brew cleanup FORMULA` or `brew cleanup`; it keeps the current version and the pinned formulae. The inspection runs no `brew` command: the executable and the Ruby code that it loads are in the prefix, which the user can change. Revision `r2` has the owner operation `brew cleanup --prune=all` on the Homebrew cache, a manual `clear` command with the bound `unbounded` (section 9, "Rules with an owner operation").

**Impact:** A removed old version cannot be used again without a reinstall of that version, which needs a source that is still available.

**Required evidence:** The layout of the Cellar and of `opt` for each supported Homebrew version, keg-only formulae, pinned formulae, versions that a service runs, and the result of `brew cleanup` on each one.

### `git.linked-worktree`

**Purpose:** Show the linked worktrees of the repositories of the user, with the work in each one that exists nowhere else, before a person removes a worktree.

**Roots:** The search roots that the user names (section 4). The walk finds each directory with a `.git` directory with the user as owner, does not enter its work tree, and reads its records in `.git/worktrees` (at most 256 for each repository). A `.git` file is a linked worktree or a submodule; its repository has its record. A repository outside the search roots, a bare repository, and a repository in the work tree of another repository are not seen, with one exception: below a worktree folder of a coding tool (section 4), a directory with a `.git` file names its record (`gitdir: PATH/.git/worktrees/NAME`), and the walk reads the repository of that record also when it is outside the search roots, as one more repository with the checks of a repository of the walk (a `.git` directory of the user, and no protected location). There, a `.git` file whose record is absent is an orphaned worktree: `record_gone` when the Git directory of the repository still exists, and `repository_gone` when it does not. The report lists each orphaned worktree with its path, its record, its reason, and its tool, reads nothing more in it, and gives it no verdict; a `.git` file that names another record (a submodule) is not reported. Each worktree whose directory is in a catalog folder has the name of the tool.

**Unit:** One linked worktree: the record `.git/worktrees/NAME` and the directory that its `gitdir` file names. The directory is present only when its `.git` file names the record again; a directory that is absent is `missing`, and a directory whose `.git` file is absent or names another record is `not_matching`.

**Evidence:** For each worktree the report gives:

| Fact | Source |
| --- | --- |
| Branch or detached state | The `HEAD` file of the record: `ref: refs/heads/NAME`, or a commit |
| Locked | The file `locked` of the record |
| Staged changes | `diff-index --cached --quiet HEAD --`: the index against the commit, with no read of the work tree |
| Changed tracked files | The index file of the record, read by Svalnir (versions 2, 3, and 4, SHA-1 object names, no split index, at most 4096 bytes in one path and path bytes of at most four times the file size), compared by metadata with the work tree; an entry with the flag skip-worktree is compared when its file exists, because that flag can hide a local edit from Git: an absent file, another kind, size, inode, modification or change time, or executable bit is a change, and so is a file of an entry with no nanoseconds that is not older than the index. No file content is read, so no clean filter runs; a file with the same content and other metadata is counted, the safe failure |
| Files that Git does not track | `ls-files -z --others --exclude-standard`, with the ignore files of each level of the repository; the list has a bound of 256 KiB, and a longer list is reported as more |
| Entries that Git ignores | `ls-files -z --others --ignored --exclude-standard --directory`, with the same bound. They are reported apart and are not in the verdict, because a build output is ignored too; `git worktree remove` deletes them with no `--force`, for example a local `.env` file |
| Commits that no branch has | `rev-list --count HEAD --not --branches --`: the commits of the `HEAD` of the worktree that no local branch has. A commit that only a tag or a remote-tracking branch has is counted |
| Landed | `symbolic-ref -q refs/remotes/origin/HEAD` gives `REF`, the remote-tracking reference that the repository names as its default branch, as the repository has it, with no fetch. When the repository has no such reference, `REF` is `refs/heads/NAME` for the first `NAME` of `[cleanup.projects].worktree_default_branches` (default `main`, then `master`; [POLICY_SPEC.md](POLICY_SPEC.md) section 3) whose local branch exists, read with `show-ref --verify --quiet refs/heads/NAME`, also with no fetch (owner decision of 2026-12-01). Then `merge-base --is-ancestor HEAD REF`. The fact is `yes` when the commit of the `HEAD` of the worktree is that commit or an ancestor of it, `no` when it is not, and `unknown` with a reason when the repository has no such reference and no local branch of the list (`default_branch_not_known`, also for a repository with no remote), when `REF` is not one reference below `refs/remotes/` (`default_branch_not_valid`), or when a query fails. The fact is not in the verdict |

The Git queries of this table use the Git executable and the constraints of `project.dependency-directory`, with the record as the Git directory and the worktree as the work tree; none of them reads the content of a work-tree file, runs a hook or a filter, or writes the index. A fact that cannot be read is `unknown` with its reason, and an unknown fact is never the absence of work. The verdict of a worktree is `has_work` when a fact shows a change that no commit has, a file that Git does not track, or a commit that no branch has, `no_work_seen` only when each of these facts is known and none shows such work, and `not_known` otherwise; the entries that Git ignores are not in the verdict, and the workflow of a `no_work_seen` worktree names them. A worktree whose directory a user exclusion contains is `excluded`, and the inspection reads nothing in it. A worktree with an absent directory has only the facts of its commits: the commits that no branch has, and "landed".

**Removal:** Manual only, never automatic, through the removal mode below. The report also gives the owner workflow, which Svalnir does not run: keep the work first (commit or stash the changes, move the files that Git does not track, and give each commit that no branch has a branch), then `git worktree remove PATH`, after `git worktree unlock PATH` for a locked worktree; `git worktree prune` for a record whose directory is absent.

**Removal mode.** Owner decision of 2026-11-30: the removal of a linked worktree is a Trash transfer. It is not a deletion, and it is not a Git command. The mode is in code for the CLI (`rules::worktrees`, `client::cleanup::plan_worktree`, the coordinator) and is not validated on a host. The mode needs the lifecycle state `manual_action_validated` of its layout, so a released build refuses the plan while the rule is `proposed`.

A plan is for one linked worktree and comes from a new inspection of that worktree. It has the action class `MoveToTrash` and the trigger `manual` ([ACTION_CONTRACTS.md](ACTION_CONTRACTS.md) section 7, "MoveToTrash"), with two targets in this sequence:

1. The directory of the worktree.
2. The record `.git/worktrees/NAME` of the repository.

The sequence is fixed. When the first transfer is complete and the second is not, the record stays without its directory; Git then reports a worktree that `git worktree prune` can remove, and each Git command in the repository continues to work. The reverse sequence can leave a directory whose `.git` file names no record. The removal is not atomic, and the result names each target that stayed in its place.

A worktree whose directory is `missing` has a plan with one target, the record. It has no work tree, so the facts of the work tree and the verdict do not apply to it. Its plan needs only that the fact "commits that no branch has" is known and zero, that the record is not locked, and that the record has no `modules` directory. Its one step has the check of the record that is given below.

The plan seals a worktree binding: the identity (device and inode) of the directory, of its `.git` file, and of the record; the commit of the `HEAD` of the record; each fact of the evidence table with its value; the verdict; and, for a worktree with work, the list of the work items. The approved root of the first target is the directory that contains the directory of the worktree, and the approved root of the second target is the directory `.git/worktrees` of the repository; the plan binds each root by its path and its object, as each file binding does. The main work tree of a repository is never a unit.

The work at risk is the work that exists only in the worktree or only through its record:

| Work | Where it is | After the two transfers |
| --- | --- | --- |
| A change of a tracked file, a file that Git does not track, and an entry that Git ignores | A file of the work tree | In the Trash, in the directory of the worktree |
| Staged content that differs from the file in the work tree | An object of the repository that only the index of the record names | Not kept. The index is in the Trash with the record, but the object stays in the repository with no reference, and Git can remove it later |
| A commit that no branch has | Objects of the repository that only the `HEAD` and the reflog of the record name | Not kept, for the same reason |

The plan builder refuses a worktree, and the check before the first step refuses it again, in each of these cases:

- The verdict is `not_known` for a worktree whose directory is present, or the worktree is `excluded` or `not_matching`.
- The fact "commits that no branch has" is not zero, or is `unknown`. The Trash does not keep such a commit, and Svalnir writes no Git reference. The report tells the user to give the commit a branch first.
- The worktree is locked. Svalnir does not unlock it.
- The record has a `modules` directory: a submodule of the worktree can have work that the evidence table does not read.
- A process of the user uses the directory (the use check of section 6), or the use is unknown.
- A target is in the catalog of protected file locations or in a path of `[protections].excluded_paths`.
- The verdict is `has_work`, and the request does not have the explicit option for a worktree with work, or a list of the inspection passed its bound, so that the confirmation cannot list each item.

A worktree with the verdict `no_work_seen` gets a plan with the usual approval, which names the entries that Git ignores. A worktree with the verdict `has_work` gets a plan only with the explicit option of the request, and its approval is a confirmation that lists each changed tracked file and each file that Git does not track, gives the count of the entries that Git ignores, and states that staged content that differs from the work tree is not kept. A generic approval flag does not replace that confirmation.

Before the first step, the coordinator runs the inspection of the one worktree again, with the Git executable and the constraints of the inspection, and compares each identity, the commit of `HEAD`, each fact, and the list of the work items with the sealed binding. A difference refuses the step, and nothing moves. With no Git executable the check is unknown, and the step is refused. Before the step of the record, the coordinator reads the record again and needs its sealed identity and the sealed commit of its `HEAD`; a difference refuses the step, and the record stays. In a plan with two targets, the step of the record also needs the complete transfer of the directory. The coordinator makes these checks; the executor reads no file of the repository. A file that changes between the first check and the first transfer goes to the Trash with the directory. A commit that a person makes in that interval changes the `HEAD` of the record, so the step of the record is refused, and the commit stays in the repository while the directory is in the Trash. A commit on a detached `HEAD` between the check of the record and its transfer is not kept: a residual risk that a promotion record examines.

The durable record of the removal is the journal record of the operation: the sealed binding with the facts and the list of the work items, the source path and the Trash item reference of each transfer, and the result of each step. It records where the files of the work tree are. It does not keep staged content or a commit, as the table above says. Svalnir has no preservation store, copies no file of the worktree, and writes no object and no reference of the repository. A transfer to the Trash is not reclaimed capacity, and the plan has no reclaim estimate. A put-back is the work of the user: the two items go from the Trash to their source paths.

A coding agent can apply this plan (`clean apply --coding-agent`, the MCP `apply` tool) only for a plan with two targets, the directory and the record, whose sealed verdict is `no_work_seen` and whose sealed fact "landed" is `yes`. This is the one exception to the refusal `coding_agent_repository_target` ([INTERFACES.md](INTERFACES.md) section 17); it is in code and not validated on a host. A plan for a worktree with work is always refused for a coding agent, because an agent cannot give the confirmation of a person, and `--with-work` with `--coding-agent` is a usage error. A plan with "landed" `no` or `unknown`, and a plan of the record alone for a worktree whose directory is absent, are refused with `coding_agent_repository_target`. For the accepted plan, `--coding-agent` permits the record in a Git directory and, in the directory of the worktree, only its own `.git` file with the sealed identity: another Git object there, for example a clone in a directory that Git ignores, which the verdict does not count, refuses the plan with `coding_agent_repository_target`. Each other limit of `--coding-agent` applies. The use check refuses the worktree in which a process of the agent runs.

`clean inspect --rule git.linked-worktree` marks each worktree that can get a plan: the mark `removal_plan` has `available`, `needs_with_work`, `refusal`, and `coding_agent` ([INTERFACES.md](INTERFACES.md) section 4). The mark is computed from the facts of the inspection with the refusals of the list above: the verdict, the commits that no branch has, the lock, the `modules` directory, the `excluded` and `not_matching` presence, and the bound of the lists of the work items. It does not include the use check, the catalog of protected file locations, or the `[protections].excluded_paths`: the plan makes them, so a marked worktree can still be refused at `clean plan`. `coding_agent` is true only for an available worktree with the verdict `no_work_seen` and "landed" `yes`.

The request is `svalnir clean plan --mode trash --rule git.linked-worktree --worktree PATH` ([INTERFACES.md](INTERFACES.md) section 4). `PATH` is the directory of the worktree, or its record `.git/worktrees/NAME` for a worktree whose directory is absent; the main work tree is refused with `main_work_tree`. `--with-work` is the explicit option for a worktree with work, and `clean apply` of such a plan needs `--with-work` again: `--yes` does not replace it. The refusals of the list above have the stable codes `worktree_work_not_known`, `worktree_commits_on_no_branch`, `worktree_locked`, `worktree_has_modules`, `unit_in_use` or `unit_use_unknown`, `protected_location` or `excluded_path`, `worktree_has_work`, and `worktree_work_list_incomplete`; [INTERFACES.md](INTERFACES.md) section 4 lists the codes of a path that names no worktree. A worktree whose recorded path goes through a symbolic link is refused with `path_not_canonical`, because the executor opens each component with no following of links. The list of the entries that Git ignores has at most 4096 entries; the confirmation gives their count, and these entries are not in the verdict. Before a step, the check of the coordinator gives `worktree_changed` (the inspection differs), `worktree_record_changed` (the record differs), `worktree_directory_not_moved` (the step of the record after a directory that did not go to the Trash), or `git_unavailable`. The MCP `plan` tool makes this plan with its `worktree` argument, for the mode `trash` and this rule only, and has no option for a worktree with work ([INTERFACES.md](INTERFACES.md) section 17); `clean apply --coding-agent` refuses each worktree plan that the exception above does not accept with `coding_agent_repository_target`.

**Required evidence:** Worktrees with each kind of work of the table, locked and missing worktrees, sparse checkouts, submodules in a worktree, repositories with SHA-256 object names and with a split index, worktrees with relative paths in their records, and the result of each owner command. For the removal mode: each refusal of the list above; a change of a fact between the plan and the first step; a first transfer that is complete with a second transfer that fails; a worktree on another volume than the Trash of the user; the state of the repository after the two transfers (`git worktree list`, `git fsck`); and each value of the fact "landed" with the coding-agent exception.

### `npm.content-cache`

npm documents a configurable cache containing an opaque content-addressed area, and describes cleanup and verification operations. Its cache is not promised as permanent package storage. [npm cache contract][npm-cache]

Discovery must identify the configured root and exact implementation version. Keep project `node_modules`, source, lockfiles, credentials, npm configuration, and separate execution caches outside this rule.

Initial support should explain and preview the owner workflow. Broad `npm cache clean --force` or `npm cache verify` must not be disguised as a fixed list of old files. A later automatic adapter needs bounded entry selection, consistency and concurrency evidence, protected-target exclusion, and a reliable work charge. Lack of those properties keeps the integration manual.

Eviction may require future downloads, credentials, or a still-available registry. Show that rebuild dependency instead of equating “cached” with “recoverable offline.”

This build has the broad operation only, as a manual owner operation of the kind `clear`: `npm cache clean --force` with the measured cache root (section 9, "Rules with an owner operation"). It has no selection of entries.

### `pip.cache`

pip provides `pip cache dir` for its configured location and states that the internal cache layout is an implementation detail. Its package-removal operation affects cached wheels; `pip cache purge` removes wheel and HTTP-cache contents. [pip caching documentation][pip-cache]

Discover the specific registered Python/pip installation and resolved cache, accounting for supported configuration. Do not select virtual environments, installed packages, source distributions retained by the user, wheelhouses, or arbitrary directories with “pip” in their name.

An owner-level purge is a separately selected broad operation, not a bounded HTTP-only candidate. Direct traversal requires a tested format-specific adapter; unknown formats are inspection-only. Preserve offline workflows and disclose download/build consequences. Do not disable caching globally as an emergency workaround.

This build has the purge as a manual owner operation of the kind `clear`, which needs `--include-clear` (section 9, "Rules with an owner operation").

### `ccache.cache`

Backlog task `RULE-23`. ccache is a compiler cache for C and C++. `ccache --clear` removes each cached file of the cache and keeps its configuration file, and `CCACHE_DIR` has priority over each configuration file, so the command acts on the measured root (section 9, "Rules with an owner operation"). The rule has the one command of the kind `clear` with `--include-clear`, no inspection of units, no configured location, and the lifecycle state `proposed`. The next build compiles each source file again, so it is slower one time.

**Documentation check.** Checked on 2026-12-05: [ccache manual][ccache-manual] (the option `--clear`, the default cache directory of macOS, and the priority of `CCACHE_DIR`). The manual does not describe the layout of the local cache, so the marker comes from the hashed layout of ccache 4, not from a reference.

### `conda.packages`

Backlog task `RULE-23`, owner decision of 2026-12-05. `conda clean --packages --tarballs --yes` removes the extracted packages that no environment uses and the downloaded package archives of the package cache, and `CONDA_PKGS_DIRS` has priority over the configuration files, so the command acts on the measured root (section 9, "Rules with an owner operation"). The root is the first entry of `pkgs_dirs` in `~/.condarc` or a configured location (section 4); with neither, the rule finds no root, because the package cache of conda has no one default location. The rule has the one command of the kind `prune`, no inspection of units, and the lifecycle state `proposed`. The clear rule `conda.package-archives` stays apart: it removes one archive with no conda command. [conda: clean][conda-clean] [conda: package locations][conda-pkgs]

### `cargo.build-output`

**Retired.** The layout `cargo-target` of `project.dependency-directory` takes the place of this rule (section 12, "Cargo output"). The identity `cargo.build-output` stays reserved: no other rule uses it, and no revision of it is registered.

Cargo documents that `cargo clean` removes generated artifacts and, without options, removes the entire target directory. The target directory is configurable. [Cargo clean documentation][cargo-clean] The layout binds a `target` directory beside `Cargo.toml` with the tag `CACHEDIR.TAG` that Cargo writes; a target directory at another location is not found, and the residual risks of section 12 apply to a shared target directory and to a release program.

### `gradle.cache-inventory`

Gradle documents separate cache families, global configuration and initialization scripts in Gradle User Home, and built-in cleanup policies. [Gradle directory and cache guidance][gradle-caches]

The initial integration attributes these categories and explains owner-managed retention. It does not recursively remove Gradle User Home or run arbitrary project cleanup tasks.

Changing Gradle retention is a separate, user-approved configuration action. It is not an implicit side effect of enabling Svalnir cleanup. Shared caches and multiple Gradle versions require producer-aware coordination; daemon absence or an old directory suffix is insufficient permission. A future eviction rule must receive its own identity, support matrix, and action gates.

### `pnpm.content-store`

pnpm documents a content-addressable store, `pnpm store path` for its location, and `pnpm store prune` to remove the packages that no project refers to. [pnpm store documentation][pnpm-store]

Discovery must resolve the store path of the specific pnpm installation and its store version. Keep project `node_modules`, source, lockfiles, credentials, and pnpm configuration outside this rule.

pnpm links files from the store into the `node_modules` directories of projects with hard links or clones. The removal of a store file whose content a project still has thus reclaims no capacity for that file. The reclaim estimate must not be the logical size of the store, and the result is the observed capacity change.

Initial support explains and previews the owner workflow. A direct traversal of the store needs a tested adapter for the store version, with consistency and concurrency evidence. Revision `r2` has the owner operation `pnpm store prune` (section 9, "Rules with an owner operation").

### `yarn.cache`

Yarn documents a cache with `yarn cache clean`, and a configurable cache folder. The cache of a project and the global mirror are different locations. [Yarn cache documentation][yarn-cache]

Discovery must identify the Yarn major version and resolve the global cache folder from its configuration. A cache inside a project is outside this rule: a project can commit it as its offline store, so it can be data that no registry gives again. Keep source, lockfiles, credentials, and Yarn configuration outside this rule.

Initial support explains and previews the owner workflow. Eviction may require future downloads and a registry that is still available. Revision `r2` has the owner operation `yarn cache clean` of Yarn 1 on the global cache (section 9, "Rules with an owner operation").

### `go.build-cache`

Go documents a build cache at the location that `go env GOCACHE` reports, removes cache entries that are not recently used automatically, and gives `go clean -cache` to remove the cache. [Go build and test caching][go-cache]

Discovery must resolve `GOCACHE` for the specific Go installation. The module cache (`GOMODCACHE`) is a different location with downloaded module source and is outside this rule. Keep `GOPATH` source, installed binaries, and workspaces outside this rule.

An active build or test reads and writes the cache. Admission needs activity evidence for the Go toolchain processes of the user. Initial support explains and previews the owner workflow. The impact is a full rebuild and a rerun of cached tests. Revision `r2` has the owner operation `go clean -cache`, a manual `clear` command; the module cache is the rule `go.module-cache` (section 9, "Rules with an owner operation").

### `uv.cache`

uv documents a cache at the location that `uv cache dir` reports, `uv cache clean` to remove entries, and `uv cache prune` to remove the entries that are not used. [uv cache documentation][uv-cache]

Discovery must resolve the cache directory of the specific uv installation. Keep virtual environments, installed tools, managed Python installations, source, and lockfiles outside this rule.

uv can link files from the cache into virtual environments with clones or hard links. As for `pnpm.content-store`, the reclaim estimate must not be the logical size of the cache. Initial support explains and previews the owner workflow; a running uv process blocks admission. Revision `r2` has the owner operation `uv cache prune` (section 9, "Rules with an owner operation").

### `homebrew.download-cache`

Homebrew documents `brew --cache` for the location of its downloads and `brew cleanup` to remove old downloads and old versions. [Homebrew manual][homebrew-manual]

The candidate is a download in the resolved cache directory only. Installed kegs, the Cellar, the Caskroom, taps, and the Homebrew repository are outside this rule. The removal of old installed versions is the separate rule `homebrew.cleanup`.

Initial support explains and previews the owner workflow. A running `brew` process blocks admission. The impact is a new download for a reinstall, which needs a network and a source that is still available.

### `cocoapods.cache`

CocoaPods documents `pod cache list` and `pod cache clean` for its download cache. [CocoaPods command reference][cocoapods-cache]

Discovery must resolve the cache of the specific CocoaPods installation. The `Pods` directory of a project, `Podfile`, `Podfile.lock`, the spec repositories, and credentials are outside this rule.

Initial support explains and previews the owner workflow. A running `pod` process blocks admission. Eviction may require future downloads and sources that are still available.

### `models.store-inventory`

**Purpose:** Show the models of the local model stores, with the storage that each model has alone and the storage that it shares with other models, before a person removes a model with the tool of its store.

**Roots:** The documented default stores below the home directory: the Ollama store `.ollama/models` (layout `ollama-manifest`) and the Hugging Face hub cache `.cache/huggingface/hub` (layout `huggingface-revision`). The inventory reads no environment variable and runs no tool, so a store that `OLLAMA_MODELS`, `HF_HOME`, or `HF_HUB_CACHE` moves is not seen. A store must be a directory of the user on a local filesystem, with no symbolic link from `/`, that the catalog of protected file locations does not protect and that no user exclusion holds or is in (`root_protected`, `root_excluded`, `root_not_local`, `root_owner`, `root_symbolic_link`).

**Candidate:** None, now and in a later revision of this rule: a model is large and slow to download again, and its removal is a decision of the user through the tool of its store. The inventory gives one entry for each manifest of the Ollama store (`HOST/NAMESPACE/MODEL:TAG`) and for each revision of each repository of the hub cache (`REPOSITORY@REVISION`, with the refs that name the revision). Each entry has the blobs that only it names (`private`) and the blobs that it names with another entry (`shared`), each with the number of blobs, the sum of `st_size`, and the sum of the allocated size; a regular file of a revision that is not a link to a blob is private. The blobs that no entry names are a separate figure (`unreferenced`), which are the units of `models.unreferenced-blobs`. A blob that an entry names and that is not a regular file of the user, for example a link to the shared blob store of the hub cache, is counted in `blobs_not_measured`. A partial download is not a blob of the inventory. The private figure is an estimate of the storage that the removal of the model gives back: an APFS clone or a hard link between two blobs is not seen.

**References:** The reader of the references follows no symbolic link and enters no other device: `manifests`, `blobs`, `snapshots`, and `refs` must each be a directory on the device of the directory that holds it, not a symbolic link, else the store is refused (`references_not_readable`). An Ollama manifest is a regular file below `manifests`, at most 256 KiB, with `layers` and an optional `config`, each with a digest `sha256:HEX`; the blob is `blobs/sha256-HEX`. A revision of the hub cache is a child of `snapshots`, and a symbolic link below it whose target is `../` repeated and `blobs/NAME` names the blob `NAME`. A file that is not a valid manifest, a link to another place, a store with the tree `manifests-v2` of a newer Ollama (`manifest_layout_unsupported`), and a bound (4,096 manifests or revisions, 20,000 directories, 200,000 entries, a depth of 32, 100,000 blobs) refuse the store with a stable reason, so a reference that is not read never makes a blob look unreferenced.

**Server:** The report names the state of the Ollama server (`running`, `not_running`, or `unknown`, from the executables `ollama` and `Ollama`); the hub cache has no server (`not_applicable`). A running server can change the store during the read, and it blocks each unit of `models.unreferenced-blobs`.

**Owner workflow:** `ollama list`, then `ollama rm MODEL`; the server removes the blobs that no manifest names at its next start. `hf cache ls`, then `hf cache rm` for a repository or a revision, or `hf cache prune` for the revisions that no branch or tag names. Svalnir runs none of them.

**Impact:** A removed model must be downloaded again from its registry, which can take a long time and needs a network.

**Required evidence:** The manifests of each supported Ollama version, also with `manifests-v2` and manifest lists, the hub cache with symbolic links and with copies, the shared blob store of the hub cache, and the figures of models that share blobs.

### `application.cache-inventory`

**Purpose:** Show the caches of the applications of the user, each with its measured size and the evidence of its owner (backlog task `APP-03`; in code in `rules::app_caches`, not validated on a host). The rule is an inspection only: it has no removal mode, no plan can use it, and it is not the universal cache rule that section 10 leaves out. Its layouts are `proposed`.

**Roots:** `Library/Caches` of the home directory (layout `library-caches-entry`), and `Library/Containers` of the home directory (layout `container-caches-directory`), which carries `needs_full_disk_access` (section 4). Each root must be a directory of the user that is not a symbolic link: else it is refused with `root_not_directory` or `root_owner_mismatch`. A root that does not exist is `absent`.

**Units:** Each child of `Library/Caches`, and the directory `NAME/Data/Library/Caches` of each child `NAME` of `Library/Containers` when each of `Data`, `Library`, and `Caches` is a directory and not a symbolic link (read with `lstat`). The names of a root are read in a sorted sequence, and the inspection lists at most 2,048 units of one root; `units_omitted` counts the others. A child that is a symbolic link is listed with the outcome `symbolic_link` and is not followed. A unit that a path of `[protections].excluded_paths` or the catalog of protected file locations covers is listed with `excluded_path` or `protected` and is not measured. Each other unit has its size from a bounded scan with the consent gate (250,000 names and 10 seconds for one unit, 120 seconds for one inspection; [RESOURCE_MODEL.md](RESOURCE_MODEL.md) section 8, "Application inventory"). A partial size is a lower bound, and an unavailable size is never zero.

**Owner evidence:** The name of the unit is the child name in `Library/Caches`, or the container name. The evidence of each unit is one of:

- `installed_application`: the name has the form of a bundle identifier, and an application of the inventory has that identifier (with the case of ASCII letters ignored). The row names the bundle.
- `identifier_in_name`: the name has the form of a bundle identifier, and no application of the inventory has it. The owner can be a command-line tool, an application on another volume, or an application that was removed.
- `no_owner_found`: the name does not have the form of a bundle identifier.

A name has the form of a bundle identifier when it is a valid identifier ([RESOURCE_MODEL.md](RESOURCE_MODEL.md) section 8) with at least two parts that `.` separates, each part not empty, and the first part starts with an ASCII letter. The inspection reads the application inventory with no size measurement.

**Owner workflow:** The application removes its own cache, or a person removes it with the application closed. Svalnir gives no workflow and runs nothing.

**Impact:** An application makes a removed cache again when it needs it; this can take time and a network. Some applications keep data in a cache directory that they cannot make again.

**Required evidence:** None for this revision, which removes nothing. A mode beyond inspection needs a rule of its own for each cache family (section 10).

**Explanation catalog.** The tracked file `crates/svalnir-agent/data/cache-families.toml` has one entry for each known cache family: a unique key, the bundle identifiers, the aliases (a folder name that is not an identifier, for example `JetBrains`), a display name, a kind, and one sentence on the consequence of a removal. Each sentence is written for Svalnir from the documentation of the producer (C-ORIGIN). The inspection of `application.cache-inventory` adds the entry whose identifier or alias is the name of a unit, compared with the case of ASCII letters folded, as `family`. An entry explains a unit; it is not owner evidence and authorizes no removal. A test checks that each entry has all fields, a unique key, and a name that no other entry has, and that no identifier is an Apple identifier.

### Clear rules

A clear rule is for a producer that has no cleanup command that is safe to run. The rule removes the contents of one cache directory of the producer, also data that a project uses now, so that the next build downloads or makes that data again. The rules use the eviction path of this specification (owner decision of 2026-11-22). Owner statement of 2026-11-30: each rule is an implementation of this project, written from the documentation of its producer; it is not a port, and it has no code and no rule text of another project. The code is in `svalnir-agent` (`rules::clear`).

**Mode.** A clear rule is manual only. Its declaration has the modes `inspection` and `manual_eviction`, and no automatic mode. These items enforce it:

- The discovery for an eviction examines a clear rule only for a manual eviction, and never for known candidates, which only an automatic operation gives.
- `automatic_roots` approves no root of a clear rule.
- A fixture lifecycle state of a test build gives a clear rule at most `manual_action_validated`.
- The registry refuses the mode `automatic_eviction` for each layout of the rule, because the declaration does not have the mode, so the controller of the agent treats each candidate of the rule as not ready.

`pre-commit.repositories` is the one exception: its declaration has the mode `inspection` only, because each of its units is a Git clone, which the repository check of section 6 refuses with no exception. A fixture lifecycle state of a test build does not change its state, so no build can plan it.

The user gives an explicit consent: `clean plan --mode evict --rule RULE --include-clear` ([INTERFACES.md](INTERFACES.md) section 4). With no `--include-clear`, the command refuses the rule before it reads a directory. The MCP server gives no `--include-clear`, so it cannot plan a clear rule. Each layout is `proposed`, so a released build refuses the `evict` mode for each clear rule. A layout leaves `proposed` only with a promotion record (section 15, [VALIDATION.md](VALIDATION.md) section 13, "Host procedure for the clear rules").

**Roots.** The root of a rule is the cache directory whose contents the rule removes. The root comes from the documented default location of the producer below the home directory. For `maven.repository`, the one element `localRepository` of `~/.m2/settings.xml` replaces the default. When that file names no location, the global settings `conf/settings.xml` of a Maven installation that the rule can locate with no tool run replace it: Homebrew (`/opt/homebrew/opt/maven/libexec` and `/usr/local/opt/maven/libexec`) and SDKMAN! (`~/.sdkman/candidates/maven/current`), in that sequence. The global settings of another installation (`MAVEN_HOME`, the Maven of an IDE, a distribution of the Maven Wrapper) are not read, so a location that only they name is not covered. A configured location in a Git work tree (a directory from the location up to the home directory, the home directory not included, has a `.git` entry) gives no root, with `configuration_in_work_tree`: a repository in the folder of a project can be the work of the user. The rule reads that file as text, to 256 KiB, with no XML comment. It replaces `${user.home}` with the home directory. The rule refuses a value with another property or with an entity, a relative value, a value with a `.` or `..` component, a value that is not below the home directory, and a file with two elements. A refused value gives no root, with a stable reason, for example `configuration_outside_home`. The rule runs no producer tool (`zig env`, `gem env`, `deno info --json`, `dotnet nuget locals`), and it reads no environment variable, because the environment of the agent or of a client is not the shell of the user. Thus a location that only an environment variable or a command-line option moves is not covered: `CARGO_HOME`, `GRADLE_USER_HOME`, `MAVEN_OPTS` and `.mvn/maven.config`, `DENO_DIR`, `NUGET_PACKAGES` and `globalPackagesFolder` of `NuGet.Config`, `ZIG_GLOBAL_CACHE_DIR`, `HEX_HOME` and `MIX_XDG`, `REBAR_CACHE_DIR`, and `BUN_INSTALL_CACHE_DIR` and `bunfig.toml`, unless the user names the location in `[[cleanup.caches.locations]]` (section 4, "Configured cache locations"), which adds a root for each of these rules. The clear rules of Milestone 4, from `npm.npx-cache` to `claude-code.scratch`, accept no configured location, so a location that `npm_config_cache`, `PLAYWRIGHT_BROWSERS_PATH`, the `--devdir` of node-gyp, `FIREBASE_EMULATORS_PATH`, `COREPACK_HOME`, `POETRY_CACHE_DIR`, `CONDA_PKGS_DIRS` or `pkgs_dirs`, `PYTHON_BUILD_CACHE_PATH`, `PRE_COMMIT_HOME`, `OLLAMA_MODELS`, `HF_HOME` or `HF_HUB_CACHE`, or `CLAUDE_CONFIG_DIR` moves is not covered. A component `*` of a default location stands for each directory at that place, in name order, to 32 roots. The names are sorted before the cut, from at most 4 096 names of one directory. A directory whose name starts with `.` and a symbolic link are not expanded. A discovery that stops at the bound is not complete.

**Units.** A unit is one child of a root. The root itself is never a unit, so the directory stays and only its contents go. For `maven.repository`, a unit is one artifact directory at some depth below the root: a directory `ARTIFACT` with a version directory `VERSION` that holds a regular file `ARTIFACT-*.pom` or `ARTIFACT-*.jar`. The walk to the artifact directories follows no symbolic link, does not enter another device or a directory whose name starts with `.`, and reads at most 200 000 directories to a depth of 16; a walk that stops at a bound makes the discovery not complete. Maven Resolver writes `_remote.repositories` in a version directory, with a line `FILE>REPOSITORY=` for a file that it downloaded and `FILE>=` for a file that `mvn install` put there. An artifact is a unit only when, in each of its version directories, a `_remote.repositories` record that the rule reads as text to 64 KiB has a line with a repository for each `.jar` and each `.pom`. Each other artifact is skipped with `protected_data`: a line with no repository, a file with no line, and a version directory with no record, for example a driver that a person copied into the repository by hand. The rule counts each entry of a version directory that it reads, and a version directory with more than 4096 entries is not attributed: no decision comes from a listing that is cut, because a file after the cut can be one that a person copied (revision `r2` of `maven.repository`; each other clear rule except `swiftpm.cache` has revision `r1`). An artifact with `maven-metadata-local.xml` is also refused. Thus missing evidence keeps the data, a local install keeps only its own artifact directory, and the other artifacts of its group are units. For the rules of Milestone 4, a guard of the declaration attributes each unit ("Rules of Milestone 4" below); a child that its guard refuses is skipped with `protected_data`, and a child of another form with `unsupported_layout`. For `nuget.packages`, a unit is one package directory, and each of its version directories must have a `.nupkg.metadata` record (JSON, to 64 KiB) whose `source` is an `http` or `https` URL; a package with a version from a local folder feed, or with a record that is absent or cannot be read, is skipped with `protected_data`.

**Markers.** Each bound root must have a cheap marker of its producer; a root with no marker is not bound as its cache and is refused with `clear_root_unmarked`, which makes the discovery not complete. The markers come from the documented or the observed layout of each producer, and no host run confirmed them: `registry/index` beside the root for `cargo.registry-cache`; `modules-2` in the root for `gradle.caches`; `specifications` beside the root for `rubygems.cache`; `https` or `http` for `deno.remote`; `registry.npmjs.org` for `deno.npm`; `file`, `https`, or `http` for `deno.gen`; a file `ID/VERSION/.nupkg.metadata` for `nuget.packages`; a child whose name has `$` for `nuget.http-cache`; `repositories` or `manifests` for `swiftpm.cache`; `h`, `o`, or `z` for `zig.global-cache`; `hexpm` for `hex.packages` and `rebar3.hex`; a child whose name has `@` for `bun.cache`; the directories `index` and `metadata` both beside the root (in the Yarn global folder) for `yarn.berry-cache`, observed on one host; `_cacache` beside the root for `npm.npx-cache`; `.links` in the root for `playwright.browsers`; `cache` beside the root for `poetry.artifacts`; the file `urls.txt` in the root for `conda.package-archives`; `versions` beside the root for `pyenv.download-cache`; the file `db.db` or `README` in the root for `pre-commit.repositories`; `manifests` or `snapshots` beside the root for `models.unreferenced-blobs`; and `projects` beside the root for `claude-code.scratch`. `maven.repository`, `node-gyp.headers`, `electron.download-cache`, `firebase.emulators`, and `corepack.cache` have no root marker: the guard of each unit attributes its content. `maven.repository` has no root marker: the check of the records of each unit attributes its content. A Deno npm cache of a registry other than `registry.npmjs.org` thus has no root. This gives each unit its own charge and its own step, and the budget of a candidate (50 GiB and 2 000 000 entries) bounds each removal. A child that the rule keeps is a skipped unit with `protected_data`. A symbolic link at the place of a unit is skipped with `symbolic_link`. Below a directory unit, the executor removes a symbolic link and does not follow it. A file unit with more than one link is skipped with `hard_linked`. The measurement and the executor refuse a unit that holds a Git repository at any depth (section 6, "Repositories in a unit"). A unit that has a file of a refused name at any depth is skipped with `protected_data`.

**Checks.** The use check of section 6 applies to each unit. A process of the user whose executable has a name of the rule blocks each unit (`active_producer`) and each step. A unit with a change in the last hour (the minimum age; the quiescence is 10 minutes) is blocked with `retention_not_elapsed`: a download can be in progress. The minimum age is a value of each declaration: `claude-code.scratch` has seven days, and each other clear rule one hour. Before each step, the coordinator makes the use check again, reads the producer processes again, and makes the check of the unit again: the unit must still be a child of its root that the rule does not keep, with the form of the rule and the owner of the user, and no file of a refused name may be below it (`protected_child`). For `maven.repository`, the unit must still be an artifact directory below directories that are not symbolic links, and the check reads each `_remote.repositories` record again; for `nuget.packages`, the check reads each `.nupkg.metadata` record again. The check applies the guard of each rule of Milestone 4 again, also to a file unit: for example, a manifest that names a blob after the plan refuses the step of that blob (`protected_child`). The walk of that check follows no symbolic link, does not enter another device, and reads at most 2 000 000 entries; a walk that stops gives `protected_child_unknown`. A unit that is gone is already absent.

| Rule ID | Default root (below the home directory) | Unit | Kept, refused, or not covered | Producer executables |
| --- | --- | --- | --- | --- |
| `cargo.registry-cache` | `.cargo/registry/cache`, `.cargo/registry/src` | One registry directory | `registry/index`, `~/.cargo/git` (its checkouts can hold work), `~/.cargo/bin`, the configuration and the credentials stay | `cargo`, `rustc`, `rust-analyzer` |
| `gradle.caches` | `.gradle/caches` | One child (a cache family, a version directory, or `user-id.txt`) | `gradle.properties` (it can hold credentials), `init.d`, `wrapper/dists`, `jdks`, `daemon`, and `native` stay | `java` |
| `maven.repository` | `.m2/repository`, or `localRepository` of `.m2/settings.xml` or of the global settings | One artifact directory (`GROUP/.../ARTIFACT`) | An artifact with `maven-metadata-local.xml`, or with a `.jar` or a `.pom` that no `_remote.repositories` record attributes to a remote repository, is refused; the group directories, each entry in no artifact directory, `settings.xml`, `settings-security.xml`, `toolchains.xml`, and `extensions.xml` stay | `java` |
| `rubygems.cache` | `.gem/ruby/*/cache`, `.local/share/gem/ruby/*/cache`, `.rbenv/versions/*/lib/ruby/gems/*/cache`, `.asdf/installs/ruby/*/lib/ruby/gems/*/cache`, `.local/share/mise/installs/ruby/*/lib/ruby/gems/*/cache`, `/opt/homebrew/lib/ruby/gems/*/cache`, `/usr/local/lib/ruby/gems/*/cache` | One regular `.gem` file | `bundler` (the bare clones of the Git sources of Bundler) and each child that is not a regular `.gem` file stay, so the symbolic links into the Cellar of Homebrew for the default gems stay; the installed gems are outside the root | `ruby` |
| `deno.remote` | `Library/Caches/deno/remote`, `Library/Caches/deno/deps` | One child | `location_data` (localStorage and the Cache API data), `deno_history.txt` (the REPL history), and each other entry of the Deno directory are outside the root | `deno` |
| `deno.npm` | `Library/Caches/deno/npm` | One registry directory | As `deno.remote` | `deno` |
| `deno.gen` | `Library/Caches/deno/gen` | One child | As `deno.remote` | `deno` |
| `nuget.packages` | `.nuget/packages` | One package directory | A package with a version whose `.nupkg.metadata` names no `http` or `https` source, or is absent, is refused; `NuGet.Config` and the other folders of `~/.nuget` are outside the root | `dotnet` |
| `nuget.http-cache` | `.local/share/NuGet/http-cache`, `.local/share/NuGet/v3-cache` | One child | The global packages are outside the root | `dotnet` |
| `swiftpm.cache` | `Library/Caches/org.swift.swiftpm` | One child | `artifacts` and `prebuilts` stay; `repositories`: each entry is a unit only when it is a bare clone directly in it that passes the check with no pins (section 6; revision `r2`) | `swift-build`, `swift-package`, `swift-frontend`, `xcodebuild`, `Xcode` |
| `zig.global-cache` | `.cache/zig` | One child (`h`, `o`, `p`, `z`, `tmp`) | The project-local `.zig-cache` directories are outside the root | `zig`, `zls` |
| `hex.packages` | `.hex/packages` | One repository directory | `hex.config` (the API key of the user) and the registry cache of `~/.hex` are outside the root | `beam.smp`, `beam` |
| `rebar3.hex` | `.cache/rebar3/hex` | One child | `bin`, `vsns`, and the global plugins of `~/.cache/rebar3` are outside the root | `beam.smp`, `beam` |
| `bun.cache` | `.bun/install/cache` | One package directory | `links` (the global link store) stays; `~/.bun/install/global` is outside the root | `bun` |
| `yarn.berry-cache` | `.yarn/berry/cache` | One regular `.zip` file | `index` and `metadata` of the Yarn global folder, the `.yarn/cache` of each project, and each child that is not a regular `.zip` file stay | `yarn`, `node` |
| `npm.npx-cache` | `.npm/_npx` | One install directory with a file `package.json` | `_cacache`, `_logs`, and the other entries of `~/.npm` are outside the root | `node`, `npm`, `npx` |
| `playwright.browsers` | `Library/Caches/ms-playwright` | One complete browser build (`BROWSER-REVISION` with `INSTALLATION_COMPLETE`) that no linked installation needs | `.links`, `__dirlock`, each other child (for example the browser profile of a tool), each build with no `INSTALLATION_COMPLETE`, and each build that the `browsers.json` of a linked installation names stay | `node` |
| `node-gyp.headers` | `Library/Caches/node-gyp` | One version directory with a file `installVersion` | Each entry with no `installVersion` stays | `node`, `node-gyp` |
| `electron.download-cache` | `Library/Caches/electron` | One directory whose name is 64 hexadecimal digits (the digest of a download address) | Each entry with another name stays | `node` |
| `firebase.emulators` | `.cache/firebase/emulators` | One file or directory whose name starts with the name of an emulator download | Each entry with another name stays | `java`, `node`, `firebase` |
| `corepack.cache` | `.cache/node/corepack/v1/*` | One version directory with a file `.corepack` | `lastKnownGood.json` is outside the roots; each entry with no `.corepack` stays | `node`, `corepack`, `pnpm`, `yarn` |
| `poetry.artifacts` | `Library/Caches/pypoetry/artifacts` | One child | `virtualenvs` and `cache` are outside the root | `python*`, `Python` |
| `conda.package-archives` | `miniconda3/pkgs`, `miniforge3/pkgs`, `mambaforge/pkgs`, `anaconda3/pkgs`, `micromamba/pkgs`, `.conda/pkgs` | One regular file `*.conda` or `*.tar.bz2` that `urls.txt` names with an `http` or `https` address | Each archive with no such line, each extracted package directory, `urls.txt`, `urls`, `cache`, and the environments stay | `conda`, `mamba`, `micromamba`, `python*`, `Python` |
| `pyenv.download-cache` | `.pyenv/cache` | One regular file | The installed versions are outside the root; each directory child stays | `pyenv`, `python-build` |
| `pre-commit.repositories` | `.cache/pre-commit` | One directory `repo*` (inspection only) | `db.db`, `README`, and `.lock` stay; the repository check refuses each unit | `pre-commit`, `python*`, `Python` |
| `models.unreferenced-blobs` | `.ollama/models/blobs`, `.cache/huggingface/hub/*/blobs` | One regular blob file that no manifest or revision names | Each named blob, each partial download, each link to the shared blob store of the hub cache, and each blob of an Ollama store with `manifests-v2` stay | `ollama`, `Ollama` |
| `claude-code.scratch` | `.claude/debug`, `.claude/shell-snapshots`, `.claude/paste-cache` | One regular file, older than seven days | The link `debug/latest` and each directory in a root stay; `projects` (the transcripts and the memory), `settings.json`, `CLAUDE.md`, `.credentials.json`, `plans`, `file-history`, and each other entry of `~/.claude` are outside the roots | None |

`java` is the executable of the Gradle daemon and of Maven. The rule cannot tell them from another Java process, so each Java process of the user blocks `gradle.caches` and `maven.repository`. `gradle.caches` is a separate identity from `gradle.cache-inventory`, which stays the inspection and owner-retention family. A unit of `bun.cache` or `deno.npm` that a project links with hard links is refused (`hard_linked`); a unit that a project shares with APFS clones gives an allocated size that is not exclusive storage, and an estimate of its private allocated bytes, which leave out the shared blocks when the volume reports the private size.

**Regeneration.** Each rule has the rebuild cost of its declaration (`low` for `rubygems.cache`, the three Deno rules, `nuget.http-cache`, `hex.packages`, `rebar3.hex`, `bun.cache`, `yarn.berry-cache`, `npm.npx-cache`, `node-gyp.headers`, `electron.download-cache`, `firebase.emulators`, `corepack.cache`, `conda.package-archives`, `pyenv.download-cache`, and `claude-code.scratch`; `high` for `models.unreferenced-blobs`; `medium` for the others). After a removal, the next build or install downloads each removed item again and needs a registry, a feed, or a server that still has it. An offline build (`cargo build --offline`, `mvn -o`, `deno --cached-only`, `HEX_OFFLINE`) fails for an item that is gone. `bundle cache` without `--all-platforms` fails for a gem whose `.gem` copy is gone. A gem that was installed from a local `.gem` file loses its only cached copy, so `gem pristine` and `bundle cache` then fail for it. `gradle.caches` also empties the local build cache, so the next build runs each task. `deno.gen` and `zig.global-cache` make their output again with no download for the content of a project.

**Yarn 2 and later.** `yarn.berry-cache` removes the archives of the `cache` folder of the global folder (`~/.yarn/berry`). The marker is the two directories `index` and `metadata` beside the root. It is independent of `enableGlobalCache`: a project with `enableGlobalCache: false` has its own `.yarn/cache`, which this root does not hold, and a project with `enableGlobalCache: true` reads its archives from this root. A project with Plug'n'Play (`.pnp.cjs`) reads these archives at run time, so a removal makes it fail until `yarn install` has downloaded them again; with `node_modules` linking, only the next install needs them. The rule has the cost `low`, the producer names `yarn` and `node` as the other Node.js rules do, and the Yarn global folder of another place is a configured location ([POLICY_SPEC.md](POLICY_SPEC.md) section 3). The inspection of `yarn.cache` (section 10) measures the same folder as a unit of its own layout; it removes nothing.

**Ruby of Homebrew.** `rubygems.cache` has the roots `/opt/homebrew/lib/ruby/gems/*/cache` and `/usr/local/lib/ruby/gems/*/cache`. Section 4 permits a root outside the home directory with the same checks as a root in it, so each root must be a local directory of the user (the owner check refuses a prefix that root owns, as the `/usr/local` of an Apple silicon host) with the marker `specifications` beside it, and no directory above it that the group or others can write (`root_ancestor_writable`; a Homebrew prefix `/usr/local` of an Intel host, which the group `admin` can write, gives this refusal). A build with the feature `test-support`, which includes the debug builds that the host runs of `docs/VALIDATION.md` section 14 used, never finds these roots: the system root of its discovery is a directory that does not exist, so a host run of `rubygems.cache` for the Homebrew roots needs a build without that feature. The cache has many symbolic links into the Cellar for the default gems; a symbolic link is never a unit (`symbolic_link`), so only a regular `.gem` file is. No host run confirmed that the removal of a `.gem` file of this cache is safe for Homebrew; a promotion record examines it.

**Rules of Milestone 4.** The documentation check of 2026-12-02 read the documentation of each producer and, where the documentation names no file, its source: [npm: folders][npm-folders] and the source of `npm exec` (an install of `_npx` is a directory with `package.json`); [Playwright: browsers][playwright-browsers] and the source of its registry (the build directory names, `.links`, and the removal of a stale browser); [node-gyp: README][node-gyp] and its source (`installVersion`); [@electron/get: README][electron-get] and its source (the directory of a download is the SHA-256 digest of its address); the source of the Firebase CLI (the emulator directory and the file names); [Corepack: README][corepack] and its source (`v1/NAME/VERSION` with `.corepack`, and `lastKnownGood.json`); [Poetry: configuration][poetry-config] and its source (`artifacts` and `cache/repositories`); [conda: package locations][conda-pkgs], [conda: clean][conda-clean], and the source of conda (`urls.txt`); [pyenv: python-build][pyenv-cache]; [pre-commit][pre-commit] and its source (`db.db`, `README`, and the `repo*` clones); [Ollama: FAQ][ollama-faq] and its source (the manifests, the blobs, and the tree `manifests-v2`); [Hugging Face: manage the cache][hf-cache]; and [Claude Code: the .claude directory][claude-directory].

- `playwright.browsers` has as units only the complete browser builds: a child whose name is a browser name of Playwright (`chromium`, `chromium_headless_shell`, `chromium_tip_of_tree`, `chromium_tip_of_tree_headless_shell`, `firefox`, `firefox_beta`, `webkit`, `ffmpeg`, or `winldd`), `-`, and a revision of digits, with the file `INSTALLATION_COMPLETE`, which Playwright writes at the end of an install. Each other child stays, for example the persistent browser profile that a tool keeps in this folder, with its cookies and sessions. The rule keeps each build that Playwright itself keeps: each file of `.links` holds the path of an installation of `playwright-core`, and the `browsers.json` of that installation names a revision for each browser and for each platform override. A build directory is the browser name with `-` replaced by `_`, then `-` and the revision; each such name is kept, also of an override for another platform. A link whose installation has no `browsers.json` keeps nothing, as Playwright removes such a link. A link file that is not a small regular file with an absolute path, a path that the mount table does not show on a local filesystem, and a `browsers.json` that cannot be read or has another form keep each build. A project that a link does not name, for example a copy that moved, needs `npx playwright install` again.
- `conda.package-archives` removes only the downloaded archives. An environment links the files of an extracted package directory with hard links or, with `allow_softlinks` or `always_softlink`, with symbolic links, which no check of a unit can see; so each extracted directory stays. An archive that an environment shares with a hard link is refused (`hard_linked`). conda writes the address of each archive that it downloads in `urls.txt`; an archive that no line names with an `http` or `https` address, for example one that `conda install ./PACKAGE.conda` copied from a local file, can be the only copy and stays (`protected_data`). A record that is absent, larger than 8 MiB, or not text keeps each archive.
- `models.unreferenced-blobs` reads each manifest of the Ollama store, or each revision of the repository of the hub cache, at discovery and before each step (`rules::models`, "`models.store-inventory`" below). A blob is a unit only when its name is the name of a complete blob (`sha256-` and 64 hexadecimal digits for Ollama; 40 or 64 hexadecimal digits for the hub cache) and no reference names it. A reference that cannot be read keeps each blob of the store. A newer Ollama keeps its named manifests as blobs below `manifests-v2`, which this revision does not read, so a store with `manifests-v2` keeps each blob. The Ollama server also removes the blobs that no manifest names at its start, unless `OLLAMA_NOPRUNE` is set.
- `claude-code.scratch` names no producer executable: Claude Code runs during the work of the user, so a running process would block each unit always. The minimum age of seven days and the use check protect the files of a session that runs. The documentation of Claude Code lists these folders as data that Claude Code removes itself after `cleanupPeriodDays` (30 days by default). The transcripts in `projects` are also an activity source of `project.dependency-directory` (section 6, "Project activity"), and no root of this rule holds them.
- Not covered, with the reason: the browsers of Puppeteer and the binary of Cypress (no record shows which project uses a build, and the backlog keeps a build that a project names); the `dlx` cache of pnpm (pnpm removes its entries after `dlxCacheMaxAge`, one day by default); the Electron headers of `~/.electron-gyp` and the engines of Prisma (no documented location); the cache of Hatch and of PDM (no documented children; the install cache of PDM is linked into projects); the `pipx run` cache (pipx removes it after 14 days); the logs of Codex (the default log directory is not documented) and the temporary folder of Gemini CLI (it holds the chats and the checkpoints of the user); and LM Studio (its models are not content-addressed, so a model directory is the data of the user).

**Not confirmed.** The default locations come from the documentation of each producer. No host run confirmed them. The macOS default of the HTTP cache of NuGet (`http-cache` or `v3-cache`) and the macOS default of the global cache of Zig (`~/.cache/zig`) are the least certain. A promotion record must confirm each root and each layout on a host (section 15).

**Required evidence:** The record of the host procedure of [VALIDATION.md](VALIDATION.md) section 13 for each rule: the default root and the configured root of each version of each producer under test, the regeneration of each removed item with that version, and each guard of this section.

### Xcode and Apple tool caches

Owner decision of 2026-11-30 (backlog task `RULE-10`): the caches of Xcode and of the simulator have clear rules, and a device support folder is regenerable data. Seven rules are clear rules of the subsection "Clear rules" above, with each of its items: the manual eviction with the consent `--include-clear` only, the markers, the use check, the repository check, the checks before each step, and the lifecycle state `proposed`. `xcode.archives` is an inspection only. The code is in `svalnir-agent` (`rules::clear`). Each rule has revision `r1`.

**Process evidence.** The process evidence of `xcode.inactive-derived-data` (section 11) applies to each rule of this subsection: a process of the user whose executable name is in `XCODE_PRODUCER_EXECUTABLES` (`Xcode`, `xcodebuild`, `XCBBuildService`, `SWBBuildService`, `swift-build`, `SourceKitService`, `sourcekit-lsp`, `xctest`, `XCTRunner`) blocks each unit (`active_producer`) and each step. Some rules add more names, in the table below. A name is compared with the file name of the executable, so the simulator service is `com.apple.CoreSimulator.CoreSimulatorService`. An inventory that is not complete makes the activity of each unit unknown. An entry of a marker is a regular file or a directory, not a symbolic link.

| Rule ID | Default root (below the home directory) | Unit | Marker | Kept | More producer executables | Cost |
| --- | --- | --- | --- | --- | --- | --- |
| `xcode.device-support` | `Library/Developer/Xcode/iOS DeviceSupport`, `watchOS DeviceSupport`, `tvOS DeviceSupport`, `visionOS DeviceSupport`, and `macOS DeviceSupport` of `Library/Developer/Xcode` | One OS version directory of one platform folder | A child directory that holds an entry `Symbols` | The platform folders; each child that is not a directory | `lldb`, `lldb-rpc-server`, `debugserver` | `medium` |
| `xcode.cache` | `Library/Caches/com.apple.dt.Xcode` | One child directory | An entry `Cache.db` or `fsCachedData` | The files of the URL cache database (`Cache.db`, `Cache.db-shm`, `Cache.db-wal`) and each child that is not a directory | None | `low` |
| `xcode.module-cache` | `Library/Developer/Xcode/DerivedData/ModuleCache.noindex` | One child | An entry `Session.modulevalidation` | `Session.modulevalidation` | `swift-frontend`, `swiftc`, `clang` | `medium` |
| `xcode.compilation-cache` | `Library/Developer/Xcode/DerivedData/CompilationCache.noindex` | One child | A directory `ModuleCache.noindex` beside the root | None | `swift-frontend`, `swiftc`, `clang` | `medium` |
| `xcode.preview-support` | `Library/Developer/Xcode/UserData/Previews/Simulator Devices`, `Library/Developer/Xcode/UserData/IB Support/Simulator Devices` | One simulator device directory | A child directory that holds an entry `device.plist` | `device_set.plist` and each child that is not a directory | `Simulator`, `launchd_sim`, `com.apple.CoreSimulator.CoreSimulatorService`, `XCPreviewAgent`, `ibtoold` | `low` |
| `xcode.documentation-cache` | `Library/Developer/Xcode/DocumentationCache` | One child | A directory `UserData` beside the root | None | None | `low` |
| `simulator.caches` | `Library/Developer/CoreSimulator/Caches` | One child | A directory `Devices` beside the root | None | `Simulator`, `launchd_sim`, `com.apple.CoreSimulator.CoreSimulatorService`, `XCPreviewAgent`, `ibtoold` | `medium` |
| `xcode.archives` | `Library/Developer/Xcode/Archives` | One date directory (inspection only) | A directory `UserData` beside the root | Each archive: the rule has no removal mode | None | `high` |

The other shared entries of a DerivedData root (`SDKStatCaches.noindex`, `SymbolCache.noindex`) have no rule. A unit of `xcode.module-cache` and of `xcode.compilation-cache` is never a unit of `xcode.inactive-derived-data`, which keeps the shared entries of its root (section 11).

**Device support.** Xcode copies the symbols of the OS of a device into a version directory of the platform folder when a person connects the device for development, and it uses them to debug and to symbolicate. A version directory has a name such as `17.0 (21A329)` or `iPhone15,2 17.0.3 (21A360)`. `clean inspect --rule xcode.device-support` gives each unit a mark among the units of its platform folder, also the skipped units: `newest` for the directories with the highest version of their platform folder, `older_than_newest` for each other directory with a version, and `version_unknown` for a name with no version. The version is the first part of the name, between spaces, that has only digits and `.` and starts with a digit; the parts are compared as numbers. The mark is a report: it gives no authority, and the rule removes a unit of the newest version too when the user selects it.

**Archives.** An archive holds the dSYM files of a build that was given to users, and no build makes the same archive again (section 5). `xcode.archives` thus has the inspection mode only and no layout that a lifecycle state can make removable: the inspection lists each date directory with its size, and no plan has one. A fixture lifecycle state of a test build keeps it `proposed`.

**Regeneration.** A removed device support directory comes back when a device of that version connects again; the copy takes some minutes, and debugging on that version waits for it. The next build of each project compiles its Clang and Swift modules again after a removal of a unit of `xcode.module-cache`, and its cached compilation outputs after a removal of a unit of `xcode.compilation-cache`. Xcode makes a preview device again for the next preview, so the first preview takes longer; data that a preview stored in its device is lost. Xcode downloads removed documentation and URL cache entries again when it needs them. The next boot of a simulator of each runtime makes its shared cache again after a removal of a unit of `simulator.caches`.

**Documentation check.** The documentation of the producer was checked on 2026-12-02. Apple does not document these folders in a reference; the sources are answers of Apple engineers and of developers in the Apple Developer Forums: device support folders ([forum thread 126459][xcode-device-support]), the folders of `~/Library/Developer` ([forum thread 812408][xcode-developer-storage]), and the preview devices ([forum thread 682439][xcode-previews-storage]). The roots, the markers, and the units come from that text and from the public knowledge of the layout. No host run confirmed them; a promotion record must confirm each one (section 15).

### Superseded versions

Backlog task `RULE-15`: the declaration form "versioned installation" is a root whose children are versions, an optional link that names the active version, and a count of the newest versions to keep. The form is in `svalnir-core` (`rule::version`: the version order, `VersionedInstallation`, and the pure function `standings`), and the rules of this subsection are clear rules of the subsection "Clear rules" above, with each of its items: the manual eviction with the consent `--include-clear` only, the markers, the use check, the repository check, the checks before each step, and the lifecycle state `proposed`. Each rule has revision `r1`.

**Versions.** A child name gives a version and a group in one of three forms: the whole name (`26.1.10909125`), a fixed prefix and one of the fixed suffixes (`gradle-8.5-bin`, whose group is the suffix), or a product name of ASCII letters followed by a release with no pre-release and no build (`IntelliJIdea2024.1`, whose group is the product; `IntelliJIdea2024.1-backup` has no version). A version is one to eight numbers separated by `.`, with an optional pre-release after `-` and an optional build after `+`, and an optional leading `v`. The numbers compare as numbers, a missing number is zero, and a version with a pre-release is lower than the same release with none; the identifiers of two pre-releases compare one by one, a number lower than a text. A name with no version of the form is not a unit (`version_unknown`).

**Units.** Only a child that can be a unit is a version: a child of the unit form of the rule, not a symbolic link, and, for a rule whose marker is an entry in a child, with that entry. Thus the empty directory of a failed download is no version and does not push a working version out of the kept count. In each group, the versions are sorted from the newest; the newest `keep` versions stay (`kept_version`), and two names with an equal version are in one place of that count. The active version stays (`active_version`). Each other version is a unit. The active version is the child of the root that the target of the active link is, or is in, with the symbolic links of the target and of the root resolved. A link that does not exist names no version. A link whose target is outside the root names no version of the root. A link whose target cannot be resolved, and a file at the place of the link that is not a symbolic link, make the active version unknown, and then no version is a unit. A listing of the root that a bound cut can only miss newer versions, so a version that the cut listing shows as superseded is superseded.

**Before each step.** The coordinator lists the root again, reads the active link again, and makes the standings again: a unit that is now active (`unit_active_version`), now one of the kept versions (`unit_kept_version`), or now has no version (`unit_version_unknown`) is refused, and a root that cannot be listed in full gives `unit_versions_not_readable`. Thus an update that moves the active link to a unit between the plan and the step refuses the step. A version that a process of the user uses is refused by the use check of section 6.

| Rule ID | Default root (below the home directory) | Name form | Keep | Active link | Marker | Producer executables | Cost |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `gradle.wrapper-dists` | `.gradle/wrapper/dists` | `gradle-VERSION-bin`, `gradle-VERSION-all` (one group for each suffix) | 2 | None | A child whose name has `gradle-` | `java` | `medium` |
| `android.ndk` | `Library/Android/sdk/ndk` | The whole name | 1 | None | A child directory that holds an entry `source.properties` | `java`, `studio`, `adb` | `medium` |
| `jetbrains.caches` | `Library/Caches/JetBrains` | `PRODUCTVERSION` (one group for each product) | 1 | None | A child directory that holds an entry `caches` | `idea`, `pycharm`, `webstorm`, `goland`, `clion`, `rider`, `rubymine`, `phpstorm`, `datagrip`, `dataspell`, `rustrover`, `aqua`, `studio` | `low` |
| `claude-code.versions` | `.local/share/claude/versions` | The whole name | 1 | `~/.local/bin/claude` | None: the name form attributes each unit | `claude` (a native version runs with its version as its file name, so the use check of section 6 protects the running version) | `low` |

A unit of `gradle.wrapper-dists`, `android.ndk`, and `jetbrains.caches` is a directory; a unit of `claude-code.versions` is a regular file or a directory. The settings of each JetBrains IDE version are in `~/Library/Application Support/JetBrains/PRODUCTVERSION`, outside the roots, so a settings directory is never a unit. A location that only an environment variable moves (`GRADLE_USER_HOME`, `ANDROID_HOME`, `XDG_DATA_HOME`) is not covered, and no rule of this subsection accepts a configured location.

**Regeneration.** A project whose wrapper names a removed Gradle distribution, or whose `ndkVersion` names a removed NDK version, downloads it again at its next build. An older IDE version that starts again makes its caches again; the local history of that version, which is in its cache directory, is gone. A removed version of Claude Code is not used by the active version.

**Not in this build.** The system images of the Android SDK that no virtual device names, the cache directories of other IDE families, and the log directories of older IDE versions: a log is not data that a producer makes again, so it belongs to the rules for logs of backlog task `RULE-22`, which have a minimum age. The images need a reader of the configuration of each virtual device; a later revision adds them.

**Documentation check.** Checked on 2026-12-02: [Gradle: the Gradle Wrapper][gradle-wrapper] (the distributions in `~/.gradle/wrapper/dists`), [Android: install and configure the NDK][android-ndk] (the side-by-side versions in `ndk/` of the SDK, and `android.ndkVersion`), [JetBrains: directories used by the IDE][jetbrains-directories] (`~/Library/Caches/JetBrains/PRODUCTVERSION` and the settings in `~/Library/Application Support/JetBrains`), and [Claude Code: set up][claude-code-setup] (each version in `~/.local/share/claude/versions` and the link `~/.local/bin/claude`). No host run confirmed the layouts; a promotion record must confirm them (section 15).

### JVM, Android, and Dart tool caches

Backlog task `RULE-08`: the parts of the Gradle user home that `gradle.caches` keeps on purpose, and the download caches of the Android Gradle plugin, of pub, of Coursier, and of Apache Ivy, are clear rules of the subsection "Clear rules" above, with each of its items: the manual eviction with the consent `--include-clear` only, the markers, the use check, the repository check, the checks before each step, and the lifecycle state `proposed`. The wrapper distributions are the rule `gradle.wrapper-dists` of "Superseded versions". Each rule has revision `r1`, its own consequence text, and no configured location.

| Rule ID | Default root (below the home directory) | Unit | Marker or guard | Kept | Producer executables | Cost |
| --- | --- | --- | --- | --- | --- | --- |
| `gradle.jdks` | `.gradle/jdks` | One JDK directory | Guard: a file `provisioned.ok` in the unit, which Gradle writes when the install of a JDK is complete | Each directory with no `provisioned.ok`, each file of the root (the lock files), and the other folders of `~/.gradle` | `java`, `studio` | `medium` |
| `android.build-cache` | `.android/build-cache` | One entry directory | Guard: a file `inputs` in the unit, which the plugin writes in each entry | Each entry with no `inputs`; the debug keystore, `adbkey`, and the virtual devices of `~/.android` are outside the root | `java`, `studio` | `low` |
| `dart.pub-cache` | `.pub-cache/hosted/*` (one root for each package repository) | One package version directory | Guard: a file `pubspec.yaml` in the unit | `.cache` and each entry with no `pubspec.yaml`; `git`, `bin`, and `global_packages` of `~/.pub-cache` are outside the roots | `dart`, `flutter`, `dartaotruntime`, `dartvm` | `medium` |
| `coursier.cache` | `Library/Caches/Coursier/v1` | One protocol directory (`https`, `http`) | A child directory `https` or `http` | Each child that is not a directory; `arc` and `jvm` of the Coursier cache are outside the root | `java`, `cs`, `coursier`, `scala-cli`, `bloop` | `medium` |
| `ivy.cache` | `.ivy2/cache` | One organization directory | A child whose name has `resolved-` (a resolved descriptor that Ivy writes in the root) | Each file of the root; `~/.ivy2/local` (the modules that a person published locally) is outside the root | `java`, `ant` | `medium` |

`java` is also the executable of the Gradle daemon, of sbt, and of Mill, so each Java process of the user blocks each rule of this table except `dart.pub-cache`. A location that only an environment variable moves (`GRADLE_USER_HOME`, `ANDROID_USER_HOME`, `PUB_CACHE`, `COURSIER_CACHE`, `ivy.home`) is not covered.

**Regeneration.** A build whose toolchain names a removed JDK downloads it again from a toolchain repository; with no repository configured or no network, the build fails. A project that uses the build cache of the Android Gradle plugin makes each removed entry again; the plugin of version 4.1 and later does not use this cache, so an entry there is usually left from an older plugin. The next `dart pub get` downloads each removed package version again, and an offline get fails for it. Coursier and Ivy download each removed artifact or module again at the next resolution; a module that only the cache had, for example from a repository that is gone, cannot be resolved again.

**Documentation check.** Checked on 2026-12-05: [Gradle: toolchains][gradle-toolchains] (the auto-provisioned JDKs in `~/.gradle/jdks`), [Dart: pub cache][dart-pub-cache] (`hosted` and `git` of the pub cache), [Coursier: cache][coursier-cache] (the default cache location of macOS), and [Apache Ivy: caches][ivy-caches] (the default cache below `~/.ivy2`). The build cache of the Android Gradle plugin and the file names `provisioned.ok` and `inputs` come from the source of each producer, not from a reference. No host run confirmed the layouts; a promotion record must confirm them (section 15).

### Electron applications and code editors

Owner decision of 2026-11-30 (backlog tasks `RULE-21` and `RULE-20`): the HTTP cache, the code cache, and the GPU caches of the data folder of a named Electron application, and the caches of the data folder of a named code editor, are clear rules of the subsection "Clear rules" above, with each of its items: the manual eviction with the consent `--include-clear` only, the markers, the use check, the repository check, the checks before each step, and the lifecycle state `proposed`. Each rule has revision `r1` and no configured location.

**Closed lists.** A unit is one directory child of a root whose name is in the closed list of the rule (the guard `name_in`); each other child is skipped with `protected_data` (a directory) or `unsupported_layout` (a file). The root, which is the data folder, is never a unit. The list of `electron.http-caches` is `Cache`, `Code Cache`, `GPUCache`, `DawnCache`, `DawnGraphiteCache`, `DawnWebGPUCache`, `GrShaderCache`, and `ShaderCache`. The list of `editor.caches` adds `CachedData`, `CachedExtensionVSIXs`, and `CachedProfilesData`. Thus the cookies, the history, `Local Storage`, `Session Storage`, `IndexedDB`, `Service Worker`, the preferences, the extension data, and, for an editor, `User` (the settings and the workspace storage), `Backups` (unsaved files), and `logs` are never a unit.

**Browsers.** A browser is not a producer of either rule: the profile folder of a browser stays protected whole, with its caches (owner decision of 2026-11-30). The roots are the data folders of named applications only, and no root holds a browser profile.

| Rule ID | Default roots (below `~/Library/Application Support`) | Marker | Producer executables | Cost |
| --- | --- | --- | --- | --- |
| `electron.http-caches` | `Slack`, `discord`, `Notion`, `obsidian`, `Postman`, `Signal`, `Figma` | A regular file `Local State` in the root, which Electron writes | `Slack`, `Discord`, `Notion`, `Obsidian`, `Postman`, `Signal`, `Figma` | `low` |
| `editor.caches` | `Code`, `Code - Insiders`, `VSCodium`, `Cursor`, `Windsurf` | A directory `User` in the root | `Electron`, `Code`, `Code - Insiders`, `VSCodium`, `Cursor`, `Windsurf`, `code`, `cursor` | `low` |

The producer executables of a rule are one list for all its roots: a running process of any named application of the rule blocks each unit of the rule (`active_producer`) and each step. This is stricter than one list for each application. A helper process of an application, such as `Slack Helper (Renderer)`, runs only beside its main process, which the list names. The use check of section 6 also refuses a unit that a process has open.

**Regeneration.** An application downloads its web content again and compiles its scripts and shaders again at its next start, so the first start is slower and needs a network for content that is not in its bundle. An editor compiles its scripts again at its next start, and downloads an extension package again when it installs that extension again.

**Not covered.** The caches of other editors and IDEs: the JetBrains IDEs have `jetbrains.caches` ("Superseded versions"); Zed and Sublime Text keep their caches in `~/Library/Caches`, whose layout is not documented. An Electron application that is not in the list has no rule.

**Documentation check.** Checked on 2026-12-05: [Electron: app.getPath][electron-paths] (the `userData` folder in `~/Library/Application Support`, and `sessionData`, which holds the Chromium caches by default) and [Visual Studio Code: settings][vscode-settings] (the `User` folder of the user settings). The cache directory names come from the Chromium layout of a user data folder, not from a reference. No host run confirmed the layouts; a promotion record must confirm them (section 15).

### Workspace storage of code editors

Backlog task `RULE-19`: `editor.workspace-storage` lists each entry of the workspace storage of a named code editor with the folder that the entry names, and marks an entry whose local folder is absent. It has the inspection mode only and no layout that a lifecycle state can permit (as `xcode.archives`): an entry can hold the unsaved state, the local history, and the chat history of the editor for one folder, and no tool makes it again. It has revision `r1`, no configured location, and the lifecycle state `proposed`.

| Rule ID | Default roots (below `~/Library/Application Support`) | Unit | Marker | Producer executables | Cost |
| --- | --- | --- | --- | --- | --- |
| `editor.workspace-storage` | `Code/User/workspaceStorage`, `Code - Insiders/User/workspaceStorage`, `VSCodium/User/workspaceStorage`, `Cursor/User/workspaceStorage`, `Windsurf/User/workspaceStorage` | One directory child of the root with a regular file `workspace.json` | A directory `globalStorage` beside the root | As `editor.caches` | `high` |

**Folder state.** The inspection reads the `workspace.json` of each unit (at most 64 KiB) and reports the URI of its key `folder`, or of its key `workspace` for a workspace file, with one of three states. `present`: the URI is a local `file` URI and the path exists. `absent`: the URI is a local `file` URI and the path does not exist. `not_checked`: the URI has another scheme (a remote or virtual folder, for example `vscode-remote` or `vscode-vfs`), a `file` URI names a host, the URI cannot be decoded, the path cannot be examined, or the record cannot be read or names no folder. A remote or virtual folder is thus never `absent`. `clean inspect` gives it in the field `folder` of each unit, with the members `uri` and `state`. The state is a report: it gives no authority, and the rule has no plan.

**Documentation check.** The layout of `workspace.json` comes from the files of the editors, not from a reference. No host run confirmed it.

### PHP and Haskell package caches

Backlog task `RULE-09` (first group): the downloaded package archives of Composer and of cabal are clear rules of the subsection "Clear rules" above, with each of its items: the manual eviction with the consent `--include-clear` only, the markers, the use check, the repository check, the checks before each step, and the lifecycle state `proposed`. Each rule has revision `r1` and no configured location.

| Rule ID | Default roots (below the home directory) | Unit | Marker | Kept | Producer executables | Cost |
| --- | --- | --- | --- | --- | --- | --- |
| `composer.files` | `Library/Caches/composer/files` | One directory child (a vendor) | A directory `repo` beside the root | `repo`, `vcs` (the Git clones of Composer), and each regular file of the root | `composer`, `php` | `low` |
| `cabal.packages` | `.cabal/packages/hackage.haskell.org`, `.cache/cabal/packages/hackage.haskell.org` | One directory child (a package with its versions) | A regular file `01-index.tar` in the root | The index files `01-index.*` and each other regular file of the root, and the store of built packages | `cabal`, `ghc` | `low` |

**Regeneration.** The next `composer install` or cabal build downloads each removed archive again and needs the package repository. A built package of the cabal store stays, so a project that uses it does not build it again.

**Not covered.** The other groups of `RULE-09` (build-system disk caches, the Git checkouts of Cargo, and the package caches of Julia and similar tools) have no rule in this build. A `cache-dir` of the configuration of Composer and a `remote-repo-cache` of the configuration of cabal are not read.

**Documentation check.** Checked on 2026-12-05: [Composer: cache-dir][composer-cache-dir] (the default of macOS and the folders `files`, `repo`, and `vcs`) and [cabal: directories][cabal-directories] (`~/.cabal` or the XDG cache directory, and the package cache below `packages`). No host run confirmed the layouts; a promotion record must confirm them (section 15).

### Compiler caches

Backlog task `RULE-09` (second group): the local disk cache of the compiler wrapper sccache is a clear rule of the subsection "Clear rules" above, with each of its items: the manual eviction with the consent `--include-clear` only, the markers, the use check, the repository check, the checks before each step, and the lifecycle state `proposed`. The rule has revision `r1` and no configured location. The cache of ccache has the owner operation of `ccache.cache` (section 9) and no clear rule.

| Rule ID | Default root (below the home directory) | Unit | Kept | Producer executables | Cost |
| --- | --- | --- | --- | --- | --- |
| `sccache.cache` | `Library/Caches/Mozilla.sccache` | One directory whose name is one hexadecimal digit (a first-level directory of the cache) | `preprocessor` and each other entry | `sccache` | `medium` |

A running `sccache` server keeps an index of its cache in memory, so it blocks each unit with `active_producer`.

**Regeneration.** The next build compiles each source again whose result was in a removed unit, and the cache fills again.

**Not covered.** A cache directory that `SCCACHE_DIR` or the configuration of sccache names is not read, and a remote storage of sccache is never a target.

**Source check.** Checked on 2026-12-05 against the source code of sccache, commit `90c1afa` (`docs/Local.md`: `~/Library/Caches/Mozilla.sccache` on macOS; `src/cache/disk.rs`: an entry is at `K1/K2/KEY`, with the first two characters of the hexadecimal key, and the preprocessor cache is in `preprocessor`). No host run confirmed the layout; a promotion record must confirm it (section 15).

### Inventories of toolchains and version managers

Backlog task `RULE-16` (first group): each rule lists the installed versions of one version manager or toolchain manager, or the Android virtual devices, at a fixed documented location. It has the inspection mode only and no layout that a lifecycle state can permit (as `editor.workspace-storage`): a project or a script can name an installed version, and only the person knows which versions are in use. Each rule has revision `r1`, no configured location, and the lifecycle state `proposed`. No rule runs a tool of the manager.

| Rule ID | Default root (below the home directory) | Unit | Marker | Default mark | Owner command | Producer executables | Cost |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `pyenv.versions` | `.pyenv/versions` | One directory child (a version) | A directory `shims` beside the root | The file `version` beside the root | `pyenv uninstall VERSION` | None | `medium` |
| `rbenv.versions` | `.rbenv/versions` | One directory child (a version) | A directory `shims` beside the root | The file `version` beside the root | `rbenv uninstall VERSION` | None | `medium` |
| `nodenv.versions` | `.nodenv/versions` | One directory child (a version) | A directory `shims` beside the root | The file `version` beside the root | `nodenv uninstall VERSION` | None | `medium` |
| `rustup.toolchains` | `.rustup/toolchains` | One directory child (a toolchain) | A regular file `settings.toml` beside the root | The key `default_toolchain` of `settings.toml` | `rustup toolchain uninstall NAME` | None | `medium` |
| `android.avd` | `.android/avd` | One directory child with a regular file `config.ini` (a device `NAME.avd`) | None | None | `avdmanager delete avd -n NAME` | `qemu-system-aarch64`, `qemu-system-x86_64`, `emulator` | `high` |
| `nvm.versions` | `.nvm/versions/node` | One directory child with a regular file `LICENSE` (a version) | None | The file `alias/default` of `.nvm` | `nvm uninstall VERSION` | None | `medium` |
| `java.user-jdks` | `Library/Java/JavaVirtualMachines` | One directory child with a regular file `Contents/Info.plist` (a JDK bundle `NAME.jdk`) | None | None | None | `java` | `medium` |
| `sdkman.candidates` | `.sdkman/candidates` | One grouped directory (a candidate, then a version) | A directory `bin` beside the root | The link `current` of the candidate | `sdk uninstall CANDIDATE VERSION` | None | `medium` |
| `asdf.installs` | `.asdf/installs` | One grouped directory (a plugin, then a version) | A directory `plugins` beside the root | The file `.tool-versions` of the home directory | `asdf uninstall PLUGIN VERSION` | None | `medium` |
| `mise.installed-versions` | `.local/share/mise/installs` | One grouped directory (a tool, then a version) | A regular file `.mise-installs.toml` in the root | The link `global` of the tool | `mise uninstall TOOL@VERSION` | None | `medium` |

**Grouped directory.** The unit of `sdkman.candidates`, `asdf.installs`, and `mise.installed-versions` is two levels below the root: a directory child of the root (the group: a candidate, a plugin, or a tool) that is not a symbolic link, does not start with `.`, and is on the device of the root, then a directory child of the group (the version). A symbolic link in a group (for example `current`, `latest`, or a version prefix of mise) is not a unit, and a regular file in a group is refused with `unsupported_layout`. The unit name is the group and the version, for example `java/21.0.2-tem`. The walk reads at most 200 000 entries of each directory and stops at the unit limit of the rule, and a walk that stops is reported as incomplete. The check before a step needs the unit at depth two with each directory on the way a plain directory. Sources of the layouts: sdkman-cli commit `5dbdea513a04` (`SDKMAN_CANDIDATES_DIR` is `candidates` in `SDKMAN_DIR`, default `$HOME/.sdkman`; the link `current` of a candidate names the default version), asdf commit `ab17b93dffe5` (`internal/data/data.go`: the installs of a plugin are in `installs/PLUGIN/VERSION` of `ASDF_DATA_DIR`, default `~/.asdf`; `internal/cli/cli.go`: `asdf uninstall NAME VERSION`), and mise commit `9c5c584c910b` (`src/runtime_symlinks.rs`: the links of a tool directory, with `global` for the version that the global configuration selects; `src/cli/uninstall.rs`: `mise uninstall TOOL@VERSION`).

**Default mark.** The inspection reads one file beside the root, at most 16 KiB, as text. For pyenv, rbenv, and nodenv: the file `version` of the manager, with each name separated by white space and with the text after `#` on a line ignored; a unit whose name is one of the names is the default. For rustup: the key `default_toolchain` before the first table of `settings.toml`; a unit whose name is the value, or starts with the value and `-` (the host triple), is the default. For SDKMAN! and mise: the target of the link `current` (SDKMAN!) or `global` (mise) of the group; a unit is the default when the last name of the target is its version. For asdf: the file `.tool-versions` of the home directory, with the text after `#` on a line ignored; a unit is the default when a line has the plugin as its first word and the version as a later word. For nvm: the file `alias/default` of `.nvm`; a unit is the default when its name is the text, is `v` and the text, or, for a text of digits and dots, starts with `v`, the text, and `.` (so `20` marks `v20.11.1`). An alias of another form, for example `lts/*` or `node`, marks no unit. A file that is absent, too large, or cannot be read marks no unit. The mark is a report: a version that a project file (for example `.python-version` or `rust-toolchain.toml`) names is not marked, and a unit with no mark can be in use.

**Running device.** A process of the user with an executable of the list of `android.avd` blocks each unit of the rule with `active_producer`. The inspection does not attribute a process to one device.

**Owner command.** `clean inspect` gives the field `version` of each unit, with the members `default` and `owner_command`. The command is the documented command of the manager with the name of the unit (for a device, the name without `.avd`; for a grouped directory, the group and the version as two words, or as `TOOL@VERSION` for mise), and `java.user-jdks` has no command: an IDE or another tool installed the JDK, and the person removes it with that tool. The command is in the form quoted for a POSIX shell when the name has other characters than letters, digits, and `._+-@`. `nvm` is a shell function, so its command runs in a shell where nvm is loaded. Svalnir prints it and does not run it. Svalnir makes no statement about which version is safe to remove.

**Not covered.** The JDK folder of the system (`/Library/Java/JavaVirtualMachines`, which the system owns and which is outside the home directory) has no inventory in this build. The version that a project file selects (for example a `.tool-versions` or `.sdkmanrc` in a project, or a `mise.toml`) is not read, and the `latest` link of a mise tool marks no unit. `mise.installs` (section 9) keeps its owner operation; `mise.installed-versions` is a separate rule that lists the same directory and removes nothing.

**Documentation check.** The roots, the file `version`, the `settings.toml` of rustup, and the commands come from the documentation of each tool. No host run confirmed the layouts; a promotion record must confirm them (section 15).

## 13. Preview and explainability

A scan may report a potential candidate without declaring it executable. Every preview distinguishes:

- Observed identity and attribution from inferred ownership.
- Inspection support from validated action modes.
- Current eligibility from missing or stale evidence.
- Logical/allocated size from reclaim estimates and admission charge.
- Expected rebuild cost from a guaranteed outcome.
- Existing authorization from an action that would require a new grant.

A dry run performs no deletion, Trash movement, producer garbage collection, permission changes, or cache repair. It may perform bounded read-only metadata queries whose privacy and cost are part of the scan contract.

Prepared plans expire and require fresh execution checks. They do not lock the filesystem. A later scan must not replace a rejected target silently while keeping the original plan ID.

Explain skipped candidates with stable reason categories, not only free-form errors: unsupported version/layout, protected data, unknown ownership, active producer, missing quiescence, unsafe namespace, stale identity, unknown link count, unknown work charge, budget exhaustion, missing access, missing authorization, or unavailable journal.

Two conditions have no category of their own. A lifecycle record or a producer record that is absent, is not a plain file, is too large, or cannot be decoded is in the category unsupported version/layout. A name below a unit that is not valid UTF-8 is in the category protected data: a rule preserves content that it cannot classify, and the unit is skipped. Process evidence that is older than its expiry is in the category missing quiescence. A source of the data that is not on a local filesystem (`source_not_local`) is in the category protected data, with the other reasons of predicate 4.

### Caches of local VM tools

Backlog task `RULE-14` (b): the download caches of Lima and of Colima, on the host and outside each VM, are clear rules of the subsection "Clear rules" above, with each of its items: the manual eviction with the consent `--include-clear` only, the markers, the use check, the repository check, the checks before each step, and the lifecycle state `proposed`. Each rule has revision `r1` and no configured location. A VM disk, an instance directory, a volume, and a container are never a unit: they are outside the roots.

| Rule ID | Default root (below the home directory) | Unit | Kept | Producer executables | Cost |
| --- | --- | --- | --- | --- | --- |
| `lima.download-cache` | `Library/Caches/lima/download/by-url-sha256` | One directory whose name is 64 hexadecimal digits (the digest of a download address, with the files `url`, `data`, and others) | Each entry with another name, and each regular file of the root | `limactl`, `colima` | `medium` |
| `colima.download-cache` | `Library/Caches/colima/caches` | One regular file whose name is 64 hexadecimal digits (the digest of a download address) | Each other entry, for example a partial download with the suffix `.downloading` or `.resume` | `colima`, `limactl` | `medium` |

A running VM of Lima or of Colima has a `limactl` process, so it blocks each unit of both rules with `active_producer`.

**Regeneration.** The next `limactl start` or `colima start` with an image that is not in the cache downloads it again and needs the image server or a mirror. An instance that exists keeps its own disk, so it starts with no download.

**Not covered.** A cache folder of Colima in `XDG_CACHE_HOME` is not read. The local cache of BuildKit that `docker buildx build --cache-to type=local,dest=PATH` writes has no rule: the person chooses its path, so it has no fixed location. The logs of the VM tools are in the instance directories, which are outside each root.

**Source check.** Checked on 2026-12-05 against the source code: Lima commit `f0d62a5` (`pkg/downloader/downloader.go`: the cache directory is `lima` in the cache directory of the user, the entry of a download is `download/by-url-sha256/` with the SHA-256 digest of the address, and `limactl prune` removes entries) and Colima commit `49dfe87` (`config/files.go`: the cache directory is `colima` in the cache directory of the user, or in `XDG_CACHE_HOME`; `util/downloader/download.go`: a download is the file `caches/` with the SHA-256 digest of the address, with the partial files `.downloading` and `.resume`). No host run confirmed the layouts; a promotion record must confirm them (section 15).

### Order of regret

A pure function of `svalnir-core` (`rule::regret`) gives each candidate and each unit of an inspection one class of regret. The class tells how much work the user loses when the unit is removed. It orders a list and a manual selection; it permits nothing, it is not an eligibility predicate, and it does not change a check of section 6. The classes, from the least regret to the most:

| Class | Condition, examined in this sequence |
| --- | --- |
| `nothing_to_redo` | The regeneration of the rule is `nothing_to_redo`: no tool needs the data again |
| `orphan` | The project of the unit is gone: the unit has the layout `derived-data-orphan-v1` of `xcode.inactive-derived-data` (section 11) |
| `quiet` | The project of the unit is `quiet` (section 6, "Project activity"), or, for a manual plan only, the checkout of the unit is below the newest N checkouts of its repository (see "Checkout rank" below) |
| `rebuild` | The regeneration of the rule is `rebuild`: a tool builds the data again, at a time cost |
| `download` | Each other unit: the regeneration of the rule is `download` (a tool downloads the data again) or is not known |

The regeneration is a fact of the rule in this build. The rule declaration type has no field for it (section 3, `regenerability`), so the registry of `svalnir-agent` (`rules::regret`) gives it from the kind of the rule:

| Regeneration | Rules |
| --- | --- |
| `nothing_to_redo` | `svalnir.expired-temporary`, and each rule whose owner command has the kind `prune` (section 9: `mise.cache`, `mise.installs`, `uv.cache`, `pnpm.content-store`, and `simulator.devices`): the producer removes only the data that it does not use |
| `rebuild` | `xcode.inactive-derived-data`, `project.dependency-directory`, `go.build-cache`, `deno.gen`, `zig.global-cache`, and `container.build-cache` |
| `download` | Each other clear rule, each rule whose owner command has the kind `clear`, and each other package cache rule of section 12 |
| `unknown` | Each other rule. An unknown regeneration has the class of a download |

A layout of installed dependencies of `project.dependency-directory` (for example `node_modules`) is downloaded again when no local cache has the packages. The class takes the value of the rule, not of the layout.

The order is total and stable: the class first, then the larger reclaim estimate (a unit with no figure after each unit with one), then the rule identity, then the path, compared as bytes. Two units with the same class, figure, rule, and path are one unit.

The disk guard does not use this order ([POLICY_SPEC.md](POLICY_SPEC.md) section 9).

### Checkout rank

The project activity of `project.dependency-directory` groups the checkouts of one repository: the main checkout and each linked worktree whose Git directory names the same common Git directory. The common Git directory is the directory that the file `commondir` of the Git directory names, relative to the Git directory, or, with no such file, the Git directory itself; the path is compared with its symbolic links resolved. The source reads that file only, with the bound of a `.git` file, and runs no Git command.

The checkouts of one group are ranked by the newest time of the project activity, the newest first: rank 1 is the newest checkout. Two checkouts with the same time are ranked by the path of the work tree. A checkout whose project activity has no time (`no_activity_evidence`, `activity_source_failed`, or `clock_unknown`), or whose common Git directory cannot be read, has no rank and does not take a rank from the others. A `busy` checkout has a rank, and stays refused. Each unit of a checkout has the evidence `checkout_rank` (rank and the number of ranked checkouts of the group), or `null`.

A manual selection can name a number N (`keep_newest_checkouts` of a preset, [INTERFACES.md](INTERFACES.md) section 4). A unit of an `active` checkout with the reason `recent_activity` and with a rank above N then counts as quiet for that manual plan: its predicate 5 is satisfied for the project part, and its class is `quiet`. The age of the unit still applies. An automatic path never uses the rank (owner decision of 2026-11-30), and a checkout with no rank never counts as quiet by its rank.

### Inspection summary

The inspection summary (`clean inspect --all`, and the `inspect` tool of `svalnir mcp` with `all`; [INTERFACES.md](INTERFACES.md) section 4) runs the inspection of each rule of the registry, in the sequence of the registry, and gives one row for each rule. The summary is a report: it gives no candidate and no authority, it runs no producer tool, and it changes no file. Each inspection keeps its own bounds and reads the cancellation; the summary reads the cancellation between two rules, and a cancelled summary gives no result, not a part of one. A rule that fails, for example a rule with no search root (`no_search_roots`), gives a row with the status `failed` and the stable code of the failure, and the other rules continue. A rule that this build does not inspect (`svalnir.expired-temporary`, `xcode.inactive-derived-data`, and `container.build-cache`) gives a row with the status `not_available`. `simulator.devices` gives the row of the inspection of its `prune` command (section 9), as each rule with an owner operation.

The kind of a row is `clear` for a clear rule, `owner_prune` or `owner_clear` for a rule with an owner operation (the kind of its command), `evict` for another rule with the manual eviction, and `inspection_only` for each other rule. The mode class of a row is the class that the lifecycle state of the rule permits now:

| Mode class | Rule |
| --- | --- |
| `automatic` | A layout permits the automatic eviction, `[disk_guard]` of the configuration requests the guard (`enabled = true`), and its `approved_rules` names the rule. The class reads the configuration, not the standing of the guard |
| `owner_operation` | A rule with an owner operation whose scope layout permits a manual action |
| `manual_eviction_with_consent` | A clear rule with a layout that permits the manual eviction |
| `manual_eviction` | Another rule with a layout that permits the manual eviction |
| `inspection_only` | Each other rule. Each rule of a released build is `proposed`, so each row of a released build has this class |

The reclaim figure of a row is the sum of the reclaim estimates of its units with no refusal and no blocker (`eligible_units`): the private allocated bytes of a unit when they are available, else its allocated bytes as an upper estimate, which `upper_bound_units` counts. A unit with no reclaim figure (the figures `not_known_linked_into_projects` and `not_known_cloned_storage`, the whole cache of an owner operation, and a linked worktree) adds nothing, and `units_without_figure` counts it. The shared bytes of the complete clone families of the units are a separate sum and are not a reclaim figure. A second table sums the rows by mode class. Each sum is an estimate and has that label: it is not a promise of a capacity change (section 7).

### Explanation of a path

`svalnir clean explain PATH` ([INTERFACES.md](INTERFACES.md) section 4) answers for one path which rule claims it and why. It runs the inspection of the inspection summary above, with its bounds, and it is a report with the same limits: no candidate, no authority, no producer tool, and no change of a file. PATH must exist; the explanation uses the path with its symbolic links resolved.

A unit claims the path when the path is the unit (`unit`) or is below it (`inside_unit`), compared also with the unit path with its symbolic links resolved. For each claim, the explanation gives the rule, its revision, kind, and lifecycle state, the layout and the reclaim figure of the unit, each mode of the rule and whether the lifecycle state of the layout permits it now, and the ten predicates of section 6 in their sequence, each with its result (`satisfied`, `not_satisfied`, or `unknown`) and a stable reason:

- A unit of a discovery (a clear rule, also a skipped unit) has the evidence of each predicate from the discovery. A predicate with no refusal has the reason `established` or `not_established`.
- A unit of an inspection (the other rules) has these results: predicate 1 `satisfied` (`layout_matched`); predicate 3 from the catalog of protected file locations (`not_protected`, `unit_protected`, or `unit_protection_unknown`); predicate 7 `not_satisfied` (`exclusion_overlap`) when the catalog or a protection of the configuration covers the unit, `unknown` when the catalog cannot classify it (`unit_protection_unknown`) or a path of the configuration below `~` has no home directory to resolve it (`exclusion_not_resolved`), else `satisfied` (`no_exclusion`); predicate 8 `satisfied` (`measured`) for a complete measurement, else `unknown` (`measurement_partial` or `not_measured`); predicates 9 and 10 `unknown` (`checked_at_admission`, `checked_before_each_step`); and each other predicate `unknown` (`not_evaluated_by_inspection`).
- Each refusal of the unit then sets the predicate that its stable reason names, with that reason: `not_satisfied`, or `unknown` for a reason that ends in `_unknown`. A reason that the table of the implementation does not name is in `other_reasons` and changes no predicate.

The explanation also gives the protection of the path: the result of the catalog of protected file locations, and each path of `[protections].excluded_paths` and of `[disk_guard.exclusions].paths` that is the path or contains it (`covers`) or that is below it (`contains_protected`). A path that no unit claims has no claim; the explanation then gives the number of units below the path. A rule whose inspection failed is named in `rules_not_inspected`, because it can claim the path. The output has no process argument: the use check gives a stable reason only (`unit_in_use`, `unit_use_unknown`), as section 6 requires.

## 14. Outcomes, failure, and backoff

Use the common operation states from [ACTION_CONTRACTS.md](ACTION_CONTRACTS.md). Rule-specific evidence enriches those states rather than creating incompatible definitions of success.

| Observation | Rule behavior |
| --- | --- |
| Candidate vanished before dispatch | Record no Svalnir deletion; do not charge it as reclaimed |
| Identity, mount, owner, or content class changed | Stop the unit; require new discovery/plan |
| Producer becomes active | Inhibit the next step; never terminate it implicitly to make cleanup possible |
| Permission denied or revoked | Report the denied capability; no automatic root retry |
| New excluded or unknown descendant appears | Preserve it and invalidate the affected unit |
| Durable recording fails | Start no permanent deletion |
| Some entries removed before failure | Report partial effects; retain remaining work as unexecuted or uncertain |
| Timeout or crash obscures an effect | Reconcile; preserve unknown outcome; no blind retry |
| Removal succeeds but capacity stays low | Record the distinction and apply no-effect backoff |
| Each step skipped, so no call was submitted | Apply no-effect backoff and end the pass; a capacity increase in the window is not a benefit of the operation |
| Target larger than its planned charge, locked, or (for an eviction) hard-linked at dispatch, or, with the `confined` policy, with a name of a hard-linked file outside the tree | Skip the target with no call ([ACTION_CONTRACTS.md](ACTION_CONTRACTS.md) section 7) |
| Cache immediately regrows | Apply rule/incident cooldown; do not repeatedly evict without limits |
| Producer command passes its deadline, or a stop arrives while it runs | Stop its process group; record `UnknownOutcome` and keep the conflict lease until a reconciliation or an acknowledgment |
| Producer command exits with a status other than 0 | Record the status and `UnknownOutcome`: a part of the data can be removed; no automatic retry |
| Executable or scope root changed after planning | Start no command; skip the target and require a new plan |

The executor may refresh read-only evidence within its bounds. Refreshing evidence cannot expand authority, alter the candidate set, or turn a consumed step into a retryable new deletion.

## 15. Verification and promotion

Each promoted revision needs a review record containing its sources, supported producer/layout versions, fixture definitions, namespace assumptions, tested exclusions, budgets, native behavior, and accepted residual risks.

| Gate | Required cases |
| --- | --- |
| Classification | Genuine disposable items, mixed content, unique artifacts, unknown layouts, misleading names |
| Ownership and roots | Custom/shared paths, wrong owner, protected-root overlap, symlinks, mount replacement |
| Activity | Active builds/writers, concurrent creation, stale locks, owner restart, failed quiescence |
| Identity and confinement | Entry replacement, rename races, inode reuse where testable, untrusted descendants |
| Accounting | Sparse/compressed files, hard links, clones, zero-byte trees, overflow, growth after planning |
| Bounds | Candidate larger than remaining limits, unbounded producer command, cancellation between steps |
| Persistence | Full journal volume, intent/dispatch/result crashes, partial effects, safe reconciliation |
| Outcomes | Trash versus eviction, open-file retention, no observed reclaim, rapid regrowth |
| Privacy and presentation | Sensitive names, control characters, redacted exports, no content collection by default |

A rule with a content allow-list, such as the children of a unit of `xcode.inactive-derived-data` (section 11), records in its promotion evidence the children that each supported producer version makes on real installations, and the list of the promoted revision agrees with that record. A list that was written without that record keeps the layout `proposed`.

Use disposable fixtures and controlled writers on the supported macOS matrix. Do not validate rules by deleting real developer caches. The one exception is the owner host procedure of [VALIDATION.md](VALIDATION.md) section 13: it removes the output that a real producer made for disposable fixture projects, in the account of the owner, with a path exclusion for each other project of the root, and only the project owner starts it. Fixtures must exercise what can go wrong, not merely demonstrate that a directory disappears.

[VALIDATION.md](VALIDATION.md) section 13 has the content of a promotion record and the host procedure for `xcode.inactive-derived-data`. The fixture tests of the repository run the path from the discovery to the removal with a fixture lifecycle state; they are not a promotion record, because no test of the repository runs a real producer.

Automatic promotion requires all applicable gates plus compatible policy and action contracts. A regression disables the affected rule revision or supported combination while preserving history. Never respond to a failed gate by loosening exclusions or quietly switching to a broader deletion command.

## References

- [Apple: Race Conditions and Secure File Operations][apple-races]
- [Apple: unlink semantics][unlink]
- [Apple: APFS volume management][apfs]
- [Apple: Xcode project-generated file locations][xcode-locations]
- [npm: Cache commands and data model][npm-cache]
- [pip: Caching and supported cache operations][pip-cache]
- [Cargo: clean command][cargo-clean]
- [Gradle: Managed directories and caches][gradle-caches]
- [pnpm: Store commands][pnpm-store]
- [Yarn: Cache clean command][yarn-cache]
- [Go: Build and test caching][go-cache]
- [uv: Cache concepts][uv-cache]
- [Homebrew: Manual][homebrew-manual]
- [CocoaPods: Command reference][cocoapods-cache]
- [VitePress: site config][vitepress-config]
- [VuePress: config][vuepress-config]
- [Expo: Expo CLI][expo-cli]
- [WXT: project structure][wxt-structure]
- [Bower: configuration][bower-config]
- [Rollup: TypeScript plugin][rollup-typescript]
- [React Router: type safety][react-router-types]
- [nyc: README][nyc-readme]
- [npm: folders][npm-folders]
- [Playwright: browsers][playwright-browsers]
- [node-gyp: README][node-gyp]
- [@electron/get: README][electron-get]
- [Corepack: README][corepack]
- [Poetry: configuration][poetry-config]
- [conda: package locations][conda-pkgs]
- [conda: clean][conda-clean]
- [pyenv: python-build][pyenv-cache]
- [pre-commit][pre-commit]
- [Ollama: FAQ][ollama-faq]
- [Hugging Face: manage the cache][hf-cache]
- [Claude Code: the .claude directory][claude-directory]
- [Codex: worktrees][codex-worktrees]
- [Codex: advanced configuration][codex-home]
- [Cursor: using the CLI][cursor-worktrees]
- [Conductor: Git worktrees][conductor-worktrees]
- [Grok Build: worktrees][grok-worktrees]
- [Claude Code: worktrees][claude-worktrees]

[apple-races]: https://developer.apple.com/library/archive/documentation/Security/Conceptual/SecureCodingGuide/Articles/RaceConditions.html
[unlink]: https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/unlink.2.html
[apfs]: https://support.apple.com/en-ie/guide/disk-utility/dskua9e6a110/mac
[xcode-locations]: https://help.apple.com/xcode/mac/current/en.lproj/deva52afe8a4.html
[npm-cache]: https://docs.npmjs.com/cli/v11/commands/npm-cache/
[pip-cache]: https://pip.pypa.io/en/stable/topics/caching/
[cargo-clean]: https://doc.rust-lang.org/cargo/commands/cargo-clean.html
[gradle-caches]: https://docs.gradle.org/current/userguide/directory_layout.html
[pnpm-store]: https://pnpm.io/cli/store
[yarn-cache]: https://yarnpkg.com/cli/cache/clean
[go-cache]: https://pkg.go.dev/cmd/go#hdr-Build_and_test_caching
[uv-cache]: https://docs.astral.sh/uv/concepts/cache/
[homebrew-manual]: https://docs.brew.sh/Manpage
[codex-worktrees]: https://developers.openai.com/codex/app/worktrees
[codex-home]: https://developers.openai.com/codex/config-advanced
[cursor-worktrees]: https://cursor.com/docs/cli/using
[conductor-worktrees]: https://www.conductor.build/docs/concepts/git-worktrees
[grok-worktrees]: https://docs.x.ai/build/features/worktrees.md
[claude-worktrees]: https://code.claude.com/docs/en/worktrees
[cocoapods-cache]: https://guides.cocoapods.org/terminal/commands.html
[vitepress-config]: https://vitepress.dev/reference/site-config
[vuepress-config]: https://vuejs.press/reference/config.html
[expo-cli]: https://docs.expo.dev/more/expo-cli/
[wxt-structure]: https://wxt.dev/guide/essentials/project-structure
[bower-config]: https://github.com/bower/spec/blob/master/config.md
[rollup-typescript]: https://github.com/rollup/plugins/tree/master/packages/typescript
[react-router-types]: https://reactrouter.com/explanation/type-safety
[nyc-readme]: https://github.com/istanbuljs/nyc
[npm-folders]: https://docs.npmjs.com/cli/configuring-npm/folders
[playwright-browsers]: https://playwright.dev/docs/browsers
[node-gyp]: https://github.com/nodejs/node-gyp
[electron-get]: https://github.com/electron/get
[corepack]: https://github.com/nodejs/corepack
[poetry-config]: https://python-poetry.org/docs/configuration/
[conda-pkgs]: https://docs.conda.io/projects/conda/en/latest/user-guide/configuration/custom-env-and-pkg-locations.html
[conda-clean]: https://docs.conda.io/projects/conda/en/latest/commands/clean.html
[pyenv-cache]: https://github.com/pyenv/pyenv/blob/master/plugins/python-build/README.md
[pre-commit]: https://pre-commit.com/
[ollama-faq]: https://docs.ollama.com/faq
[hf-cache]: https://huggingface.co/docs/huggingface_hub/guides/manage-cache
[claude-directory]: https://code.claude.com/docs/en/claude-directory
[xcode-device-support]: https://developer.apple.com/forums/thread/126459
[xcode-developer-storage]: https://developer.apple.com/forums/thread/812408
[xcode-previews-storage]: https://developer.apple.com/forums/thread/682439
[simctl-delete-unavailable]: https://developer.apple.com/forums/thread/837906
[simctl-delete-help]: https://discussions.apple.com/thread/256257121
[docker-system-df]: https://docs.docker.com/reference/cli/docker/system/df/
[gradle-wrapper]: https://docs.gradle.org/current/userguide/gradle_wrapper.html
[android-ndk]: https://developer.android.com/studio/projects/install-ndk
[jetbrains-directories]: https://www.jetbrains.com/help/idea/directories-used-by-the-ide-to-store-settings-caches-plugins-and-logs.html
[claude-code-setup]: https://code.claude.com/docs/en/setup
[gradle-toolchains]: https://docs.gradle.org/current/userguide/toolchains.html
[dart-pub-cache]: https://dart.dev/tools/pub/cmd/pub-cache
[coursier-cache]: https://get-coursier.io/docs/cache
[ivy-caches]: https://ant.apache.org/ivy/history/latest-milestone/settings/caches.html
[electron-paths]: https://www.electronjs.org/docs/latest/api/app#appgetpathname
[vscode-settings]: https://code.visualstudio.com/docs/configure/settings
[ccache-manual]: https://ccache.dev/manual/latest.html
[composer-cache-dir]: https://getcomposer.org/doc/06-config.md#cache-dir
[cabal-directories]: https://cabal.readthedocs.io/en/stable/config.html#directories
