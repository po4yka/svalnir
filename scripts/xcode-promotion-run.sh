#!/usr/bin/env bash
# Run the host procedure of xcode.inactive-derived-data in the account of the
# owner: docs/VALIDATION.md section 13, "Host procedure for
# `xcode.inactive-derived-data`", and the owner checklist of
# docs/validation/README.md.
#
# Usage:
#   scripts/xcode-promotion-run.sh --projects FILE [--out DIR] [--bin DIR]
#       [--steps FIRST-LAST] [--no-wait]
#   scripts/xcode-promotion-run.sh --projects FILE --orphan [--out DIR]
#       [--bin DIR] [--no-wait]
#   scripts/xcode-promotion-run.sh --self-test --bin DIR
#
# Only the project owner runs this script. It removes the units of the
# disposable fixture projects in the DerivedData root of the account of the
# owner, and it evicts no unit of a project that is not a fixture:
#   - A fixture project has the file .svalnir-promotion-fixture in the folder
#     of its .xcodeproj, with the run identifier on its first line. A
#     directory of the DerivedData root is a fixture directory only when it
#     is a directory (not a symbolic link), its info.plist names a listed
#     project with that marker, and it is in the fixture manifest
#     (fixture-directories.txt in the output directory) or is added to it at
#     that time. A directory of the manifest stays a fixture directory while
#     its info.plist names the same project, also after its project folder
#     is gone (the orphan layout).
#   - Before each step from step 9 on, before each plan, and before each
#     apply, the script adds a path exclusion (`config exclusions add`) for
#     each entry of the DerivedData root that is not a fixture directory,
#     and lists the exclusions again to verify each one. It stops when it
#     cannot read the root, when an add fails, or when the verification
#     fails.
#   - Each configuration document that the script applies has each path
#     exclusion of the configuration in effect.
#   - Each target of each plan must be in a fixture directory, else the
#     script stops before an apply.
#   - At the end, and after an error or Control-C, the script removes only
#     the exclusions that it added (own-exclusions.txt in the output
#     directory). It keeps them when the agent of step 21 is still running.
# It refuses to start when:
#   - the user is the superuser;
#   - the run marker ~/.svalnir-xcode-promotion-run does not exist or has no
#     run identifier (letters, digits, ".", "_", or "-") on its first line;
#   - Xcode has a custom DerivedData location;
#   - the DerivedData root is a symbolic link or cannot be read;
#   - SVALNIR_STATE_DIR is not absolute, or is a default state directory
#     of Svalnir (the run uses a state directory of its own).
#
# The script runs each step that a script can run, prints each manual step
# and waits for Enter (or continues with --no-wait), and writes the outputs
# that the promotion record needs into one directory. For each command it
# writes a command record: NAME.cmd (the command, the start and end time in
# UTC, and the exit status), the standard output in NAME.EXT, and the
# standard error in NAME.err. The exclusions directory has one list of the
# excluded paths for each protection.
#
# The projects file has one line for each disposable project, with four or
# five fields separated by "|", and "#" for a comment:
#   NAME|PROJECT_PATH.xcodeproj|SCHEME|DESTINATION[|ROLE]
# for example:
#   macapp|/Users/me/PromotionFixtures/MacApp/MacApp.xcodeproj|MacApp|platform=macOS
#   iosapp|/Users/me/PromotionFixtures/IOSApp/IOSApp.xcodeproj|IOSApp|platform=iOS Simulator,name=iPhone 17
#   reserve|/Users/me/PromotionFixtures/Reserve/Reserve.xcodeproj|Reserve|platform=macOS|reserve
# ROLE is empty for a project of the main steps, "reserve" for the one
# reserve project of steps 15 to 18, and "orphan" for a project of the
# orphan layout (--orphan). The first project with no role is the "long"
# project of steps 9, 17, and 23: its clean build must take more than one
# minute. Step 15 puts its exclusion fixtures in that project.
#
# The steps are 2 to 24. Step 1 (the run marker and the fixture projects) is
# manual and comes first. Step 12 (the age) is a wait of 14 days: the script
# stops after step 12, and the next run starts with --steps 13-24. Step 19
# makes new units, so the script also stops after step 19 for a second wait
# of 14 days before --steps 20-24 (host run 5, D-22). Run --orphan for the
# orphan layout after step 19 and before step 20. The rule takes the age of
# a unit from the newest modification time and status change time (ctime)
# of its content, and touch sets the ctime to now, so the touch method of
# step 12 cannot make a unit old enough (host run 5, D-19). Run one Xcode
# version at a time: set DEVELOPER_DIR, and run steps 6 to 8 again for each
# further Xcode version with --steps 6-8 and a new output directory.
#
# --self-test makes a fixture DerivedData root and a state directory in a
# temporary directory, runs only the exclusion step and the release step
# against them with the svalnir executable of --bin, lists each excluded
# path, and removes the temporary directory. It runs no step of the
# procedure and reads no DerivedData of the account.

set -euo pipefail

readonly RULE="xcode.inactive-derived-data"
readonly BATCH_BYTES=1073741824
readonly BATCH_ITEMS=256
readonly FIXTURE_MARKER_NAME=".svalnir-promotion-fixture"

fail() {
    printf 'xcode-promotion-run: %s\n' "$*" >&2
    exit 1
}

usage() {
    sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
}

repo_root="$(cd "$(dirname "$0")/.." && pwd -P)"
out_dir="$repo_root/docs/validation/xcode.inactive-derived-data-r4"
bin_dir="$repo_root/target/release"
projects_file=""
first_step=2
last_step=24
wait_for_user=1
mode=steps

while [ "$#" -gt 0 ]; do
    case "$1" in
        --projects) projects_file="${2:?--projects needs a file}"; shift 2 ;;
        --out) out_dir="${2:?--out needs a directory}"; shift 2 ;;
        --bin) bin_dir="${2:?--bin needs a directory}"; shift 2 ;;
        --steps)
            range="${2:?--steps needs FIRST-LAST}"
            first_step="${range%-*}"
            last_step="${range#*-}"
            shift 2
            ;;
        --orphan) mode=orphan; shift ;;
        --self-test) mode=self_test; shift ;;
        --no-wait) wait_for_user=0; shift ;;
        -h | --help) usage ;;
        *) fail "unknown argument: $1" ;;
    esac
done

# These are set by configure_run or by self_test, before any use.
derived_data=""
run_marker=""
run_id=""
svalnir="$bin_dir/svalnir"
svalnir_agent="$bin_dir/svalnir-agent"

# --- Guards -----------------------------------------------------------------

# Reads the run identifier from the run marker.
load_run_id() {
    [ -f "$run_marker" ] && [ ! -L "$run_marker" ] \
        || fail "the run marker $run_marker does not exist; make it at step 1 with a run identifier on its first line"
    IFS= read -r run_id <"$run_marker" || [ -n "$run_id" ] || fail "the run marker $run_marker is empty"
    case "$run_id" in
        '' | *[!A-Za-z0-9._-]*) fail "the run identifier in $run_marker must have only letters, digits, '.', '_', and '-'" ;;
    esac
    [ "${#run_id}" -le 64 ] || fail "the run identifier in $run_marker is longer than 64 characters"
}

# The path of an existing directory with each symbolic link resolved, or
# the path itself.
resolved() {
    if [ -d "$1" ]; then (cd "$1" && pwd -P); else printf '%s\n' "$1"; fi
}

check_account() {
    local default
    [ "$(id -u)" -ne 0 ] || fail "the superuser cannot run this script"
    load_run_id
    if defaults read com.apple.dt.Xcode IDECustomDerivedDataLocation >/dev/null 2>&1; then
        fail "Xcode has a custom DerivedData location; the procedure needs the default location"
    fi
    case "$SVALNIR_STATE_DIR" in
        /*) ;;
        *) fail "SVALNIR_STATE_DIR must be an absolute path" ;;
    esac
    for default in "$HOME/Library/Application Support/Svalnir" \
        "$HOME/Library/Application Support/Svalnir Development"; do
        if [ "$(resolved "$SVALNIR_STATE_DIR")" = "$(resolved "$default")" ] \
            || { [ -d "$SVALNIR_STATE_DIR" ] && [ -d "$default" ] \
                && [ "$(stat -f '%d:%i' "$SVALNIR_STATE_DIR")" = "$(stat -f '%d:%i' "$default")" ]; }; then
            fail "SVALNIR_STATE_DIR is the state directory $default; the run needs a state directory of its own"
        fi
    done
    check_installed_agents
}

# Stops when an installed LaunchAgent of Svalnir runs an executable of the
# run (--bin): step 3 builds that executable with the promoted layout, and
# the installed agent would use it with the state directory of the owner and
# with none of the exclusions of the run.
check_installed_agents() {
    local plist program bin_real build_real directory
    bin_real="$(resolved "${bin_dir%/}")"
    build_real="$(resolved "$repo_root/target/release")"
    for plist in "$HOME/Library/LaunchAgents/dev.po4yka.svalnir.agent.plist" \
        "$HOME/Library/LaunchAgents/dev.po4yka.svalnir.development.agent.plist"; do
        [ -f "$plist" ] || continue
        program="$(plutil -extract ProgramArguments.0 raw -o - "$plist" 2>/dev/null \
            || plutil -extract Program raw -o - "$plist" 2>/dev/null || true)"
        [ -n "$program" ] || continue
        directory="$(resolved "$(dirname "$program")")"
        if [ "$directory" = "$bin_real" ] || [ "$directory" = "$build_real" ]; then
            fail "the installed LaunchAgent $plist runs $program, an executable of the run (--bin, or target/release of step 3); uninstall it (svalnir agent uninstall)"
        fi
    done
}

# --- Files of the output directory ------------------------------------------

manifest() {
    printf '%s/fixture-directories.txt' "$out_dir"
}

own_exclusions() {
    printf '%s/own-exclusions.txt' "$out_dir"
}

reserve_file() {
    printf '%s/reserve-exclusion.txt' "$out_dir"
}

stamp() {
    date -u +%Y%m%dT%H%M%SZ
}

utc() {
    date -u +%Y-%m-%dT%H:%M:%SZ
}

# --- Records ----------------------------------------------------------------

# record NAME EXT COMMAND...: runs the command and writes NAME.cmd,
# NAME.EXT, and NAME.err in the output directory. Returns the exit status
# of the command. The standard input of the command is /dev/null.
record() {
    local name="$1" extension="$2" status
    shift 2
    {
        printf '$'
        printf ' %q' "$@"
        printf '\n# started at %s\n' "$(utc)"
    } >"$out_dir/$name.cmd"
    set +e
    "$@" >"$out_dir/$name.$extension" 2>"$out_dir/$name.err" </dev/null
    status=$?
    set -e
    printf '# ended at %s\n# exit status: %s\n' "$(utc)" "$status" >>"$out_dir/$name.cmd"
    printf '  %s: exit status %s\n' "$name" "$status"
    return "$status"
}

# The same, for a command that asks a question on the terminal: the
# standard input and the standard error (with the question) stay on the
# terminal, and only the standard output goes to the file. `clean apply`
# asks only when both are a terminal. NAME.err is not written.
record_interactive() {
    local name="$1" extension="$2" status
    shift 2
    {
        printf '$'
        printf ' %q' "$@"
        printf '\n# started at %s (interactive)\n' "$(utc)"
    } >"$out_dir/$name.cmd"
    set +e
    "$@" >"$out_dir/$name.$extension" </dev/tty 2>/dev/tty
    status=$?
    set -e
    printf '# ended at %s\n# exit status: %s\n' "$(utc)" "$status" >>"$out_dir/$name.cmd"
    printf '  %s: exit status %s\n' "$name" "$status"
    return "$status"
}

manual() {
    printf '\n--- Manual step ---\n%s\n' "$*"
    printf '%s manual: %s\n' "$(utc)" "$*" >>"$out_dir/manual-steps.txt"
    if [ "$wait_for_user" -eq 1 ]; then
        printf 'Press Enter when it is done. '
        read -r _ </dev/tty
    fi
}

note() {
    printf '%s\n' "$*"
    printf '%s note: %s\n' "$(utc)" "$*" >>"$out_dir/manual-steps.txt"
}

# Reads one JSON value with plutil, which is on each Mac.
json_value() {
    plutil -extract "$2" raw -o - "$1" 2>/dev/null || printf 'absent'
}

# --- Projects ---------------------------------------------------------------

project_lines() {
    grep -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$projects_file" || true
}

# The lines of the projects with the role ROLE ("" for the main projects).
role_lines() {
    local line name path scheme destination role
    while IFS= read -r line; do
        IFS='|' read -r name path scheme destination role <<<"$line"
        [ "$role" = "$1" ] && printf '%s\n' "$line"
    done < <(project_lines)
    return 0
}

first_project_line() {
    local line
    while IFS= read -r line; do
        printf '%s\n' "$line"
        return 0
    done < <(role_lines "")
    return 0
}

# The path of the one reserve project.
reserve_project_path() {
    local line name path _rest
    while IFS= read -r line; do
        IFS='|' read -r name path _rest <<<"$line"
        printf '%s\n' "$path"
        return 0
    done < <(role_lines reserve)
    return 0
}

check_projects_file() {
    local reserves=0 line name path scheme destination role first_path
    [ -n "$(first_project_line)" ] || fail "the projects file has no project with no role"
    while IFS= read -r line; do
        reserves=$((reserves + 1))
    done < <(role_lines reserve)
    [ "$reserves" -eq 1 ] || fail "the projects file must have one project with the role reserve (it has $reserves)"
    IFS='|' read -r name first_path _ <<<"$(first_project_line)"
    [ "$first_path" != "$(reserve_project_path)" ] \
        || fail "the reserve project must not be the first project with no role"
    while IFS= read -r line; do
        IFS='|' read -r name path scheme destination role <<<"$line"
        case "$name" in '' | . | .. | *[!A-Za-z0-9._-]*) fail "invalid fixture name in the projects file" ;; esac
        case "$role" in '' | reserve | orphan) ;; *) fail "the project $name has the unknown role '$role'" ;; esac
        case "$path" in /*.xcodeproj) ;; *) fail "the project $name needs an absolute path to an .xcodeproj" ;; esac
    done < <(project_lines)
}

# 0 when the folder of the project PATH has the fixture marker of this run.
project_is_marked() {
    local marker first
    marker="$(dirname "$1")/$FIXTURE_MARKER_NAME"
    [ -f "$marker" ] && [ ! -L "$marker" ] || return 1
    IFS= read -r first <"$marker" || [ -n "$first" ] || return 1
    [ "$first" = "$run_id" ]
}

# 0 when WORKSPACE is the path of a listed project with the fixture marker.
names_marked_project() {
    local line name path _rest
    while IFS= read -r line; do
        IFS='|' read -r name path _rest <<<"$line"
        if [ "$path" = "$1" ] && project_is_marked "$path"; then
            return 0
        fi
    done < <(project_lines)
    return 1
}

# --- The DerivedData root ---------------------------------------------------

# Prints each entry name of the DerivedData root, one on each line. Stops
# the script when the root is not a directory or cannot be read, and when a
# name has a line break. An absent root has no entry. Call it with a
# redirection to a file, never in a pipeline or a process substitution, so
# that a stop stops the script.
root_entries() {
    local raw entry name status
    if [ ! -e "$derived_data" ] && [ ! -L "$derived_data" ]; then
        return 0
    fi
    [ -d "$derived_data" ] && [ ! -L "$derived_data" ] \
        || fail "the DerivedData root $derived_data is not a directory; stop"
    [ -r "$derived_data" ] && [ -x "$derived_data" ] \
        || fail "cannot read the DerivedData root $derived_data; stop"
    raw="$(mktemp "$out_dir/root.XXXXXX")"
    set +e
    find "$derived_data" -mindepth 1 -maxdepth 1 -print0 >"$raw" 2>"$raw.err"
    status=$?
    set -e
    if [ "$status" -ne 0 ] || [ -s "$raw.err" ]; then
        fail "cannot read the DerivedData root $derived_data (find: exit status $status, $(head -c 300 "$raw.err")); stop"
    fi
    while IFS= read -r -d '' entry; do
        name="${entry##*/}"
        case "$name" in
            *$'\n'*) fail "an entry of the DerivedData root has a line break in its name; stop" ;;
        esac
        printf '%s\n' "$name"
    done <"$raw"
    rm -f "$raw" "$raw.err"
}

# Prints the project path that the manifest has for the directory NAME.
manifest_workspace() {
    local entry workspace
    [ -f "$(manifest)" ] || return 1
    local run
    while IFS=$'\t' read -r entry workspace run; do
        if [ "$entry" = "$1" ] && [ "$run" = "$run_id" ]; then
            printf '%s\n' "$workspace"
            return 0
        fi
    done <"$(manifest)"
    return 1
}

# 0 when the entry NAME of the DerivedData root is a fixture directory. A
# new fixture directory is added to the manifest.
is_fixture_directory() {
    local name="$1" directory plist workspace recorded
    case "$name" in '' | *$'\t'* | . | ..) return 1 ;; esac
    directory="$derived_data/$name"
    [ -d "$directory" ] && [ ! -L "$directory" ] || return 1
    plist="$directory/info.plist"
    [ -f "$plist" ] && [ ! -L "$plist" ] || return 1
    workspace="$(plutil -extract WorkspacePath raw -o - "$plist" 2>/dev/null)" || return 1
    [ -n "$workspace" ] || return 1
    if recorded="$(manifest_workspace "$name")"; then
        [ "$recorded" = "$workspace" ]
        return
    fi
    names_marked_project "$workspace" || return 1
    printf '%s\t%s\t%s\n' "$name" "$workspace" "$run_id" >>"$(manifest)"
}

fixture_in_scope() {
    local workspace line name path scheme destination role
    is_fixture_directory "$1" || return 1
    workspace="$(manifest_workspace "$1")" || return 1
    while IFS= read -r line; do
        IFS='|' read -r name path scheme destination role <<<"$line"
        if [ "$path" = "$workspace" ]; then
            if [ "$mode" = orphan ]; then
                [ "$role" = orphan ]
            else
                [ "$role" != orphan ] && project_is_marked "$path"
            fi
            return
        fi
    done < <(project_lines)
    return 1
}

automatic_root_snapshot=""

verify_automatic_root() {
    local entries identity name path snapshot count=0
    if [ ! -d "$derived_data" ] || [ ! -O "$derived_data" ] || [ "$(resolved "$derived_data")" != "$derived_data" ]; then
        fail "automatic validation needs an isolated DerivedData directory of the owner, with no symbolic links"
    fi
    snapshot="$(stat -f '%d:%i' "$derived_data")" || fail "cannot identify the DerivedData root"
    entries="$(root_entries)" || fail "cannot inspect the automatic validation root"
    while IFS= read -r name; do
        [ -n "$name" ] || continue
        path="$derived_data/$name"
        [ ! -L "$path" ] && [ -O "$path" ] || fail "automatic validation refuses links and entries of another owner"
        case "$name" in
            .DS_Store)
                [ -f "$path" ] || fail "unexpected .DS_Store in the automatic validation root"
                continue
                ;;
            ModuleCache.noindex | SDKStatCaches.noindex | SymbolCache.noindex | CompilationCache.noindex)
                [ -d "$path" ] || fail "unexpected shared cache in the automatic validation root"
                continue
                ;;
        esac
        manifest_workspace "$name" >/dev/null || fail "automatic validation refuses a project outside the fixture manifest"
        if fixture_in_scope "$name"; then
            count=$((count + 1))
        elif ! mode=orphan fixture_in_scope "$name"; then
            fail "automatic validation refuses an unverified fixture"
        fi
        identity="$(stat -f '%d:%i:%N' "$path")" || fail "cannot identify a fixture directory"
        snapshot+=$'\n'"$identity"
    done <<<"$entries"
    [ "$count" -gt 0 ] || fail "automatic validation needs a marked project"
    snapshot="$(LC_ALL=C sort <<<"$snapshot")" || fail "cannot read the identities of the fixtures"
    if [ -z "$automatic_root_snapshot" ]; then
        automatic_root_snapshot="$snapshot"
    elif [ "$snapshot" != "$automatic_root_snapshot" ]; then
        fail "the DerivedData root or the fixture directories changed during automatic validation"
    fi
}

# The fixture directory of the project PATH, from the manifest.
fixture_directory_of() {
    local entry workspace run
    [ -f "$(manifest)" ] || return 1
    while IFS=$'\t' read -r entry workspace run; do
        if [ "$workspace" = "$1" ] && [ "$run" = "$run_id" ] && is_fixture_directory "$entry"; then
            printf '%s/%s\n' "$derived_data" "$entry"
            return 0
        fi
    done <"$(manifest)"
    return 1
}

# The fixture directories of the main projects and of the reserve project.
project_directories() {
    local line name path _rest
    while IFS= read -r line; do
        IFS='|' read -r name path _rest <<<"$line"
        fixture_directory_of "$path" || true
    done < <(role_lines ""; role_lines reserve)
    return 0
}

# --- Path exclusions --------------------------------------------------------

# Writes the exclusion list of the configuration in effect (JSON) to FILE.
list_exclusions() {
    "$svalnir" config exclusions list --no-size --format json >"$1" 2>"$1.err" </dev/null \
        || fail "config exclusions list failed: $(head -c 300 "$1.err"); stop"
    rm -f "$1.err"
}

# Prints the path of each exclusion of the JSON list FILE with the scope
# SCOPE (manual_and_automatic or automatic), one on each line.
listed_paths() {
    local index=0 scope path
    while scope="$(plutil -extract "result.exclusions.$index.scope" raw -o - "$1" 2>/dev/null)"; do
        path="$(plutil -extract "result.exclusions.$index.path" raw -o - "$1" 2>/dev/null)" \
            || fail "the exclusion list $1 has no path at index $index; stop"
        [ "$scope" = "$2" ] && printf '%s\n' "$path"
        index=$((index + 1))
    done
    [ "$index" -gt 0 ] || fail "the exclusion list $1 has no exclusion (the default personal folders are missing); stop"
}

# Writes the paths of scope "all" (manual_and_automatic) of the
# configuration in effect to FILE.
listed_now() {
    local listing
    listing="$(mktemp "$out_dir/listing.XXXXXX")"
    list_exclusions "$listing"
    listed_paths "$listing" manual_and_automatic >"$1"
    rm -f "$listing"
}

exclusion_count=0
exclusion_error=""

# change_exclusion add|remove PATH: runs `config exclusions add|remove` and
# keeps the new revision. Returns 1 and sets exclusion_error to the error
# code when the command refuses the change or gives no revision. It never
# stops the script, so that the release at the exit can use it.
change_exclusion() {
    local action="$1" path="$2" name revision
    exclusion_count=$((exclusion_count + 1))
    exclusion_error=""
    name="exclusions/$action-$(stamp)-$$-$exclusion_count"
    if record "$name" json "$svalnir" config exclusions "$action" "$path" --format json >/dev/null; then
        revision="$(json_value "$out_dir/$name.json" result.report.revision.revision_id)"
        if [ "$revision" = absent ]; then
            exclusion_error=no_revision
            return 1
        fi
        printf '%s\n' "$revision" >"$out_dir/revision.txt"
        return 0
    fi
    exclusion_error="$(json_value "$out_dir/$name.json" error.code)"
    return 1
}

# add_exclusion KIND PATH: adds the exclusion and records it as an own
# exclusion of the kind KIND (foreign or reserve). An exclusion that is
# already present is not an own exclusion; the verification after it shows
# that it protects. Each other refusal stops the script.
add_exclusion() {
    local kind="$1" path="$2"
    if change_exclusion add "$path"; then
        printf '%s\t%s\n' "$kind" "$path" >>"$(own_exclusions)"
        return 0
    fi
    [ "$exclusion_error" = exclusion_already_present ] \
        || fail "config exclusions add $path was refused ($exclusion_error); the path stays unprotected, so stop"
}

# 0 when the list FILE (one path on each line) has PATH.
has_line() {
    [ -f "$1" ] && grep -Fxq -- "$2" "$1"
}

# protect_derived_data LABEL: adds an exclusion for each entry of the
# DerivedData root that is not a fixture directory, verifies the list, and
# writes each excluded path to exclusions/LABEL.txt.
protect_derived_data() {
    local label="$1" entries listed protected name path
    if [ -n "$automatic_root_snapshot" ]; then verify_automatic_root; fi
    [ -x "$svalnir" ] || fail "no svalnir in $bin_dir; the protection needs it; stop"
    mkdir -p "$out_dir/exclusions"
    entries="$(mktemp "$out_dir/entries.XXXXXX")"
    listed="$(mktemp "$out_dir/listed.XXXXXX")"
    protected="$out_dir/exclusions/$label.txt"
    root_entries >"$entries"
    listed_now "$listed"
    : >"$protected"
    while IFS= read -r name; do
        [ -n "$name" ] || continue
        fixture_in_scope "$name" && continue
        path="$derived_data/$name"
        has_line "$listed" "$path" || add_exclusion foreign "$path"
        printf '%s\n' "$path" >>"$protected"
    done <"$entries"
    if [ -f "$(reserve_file)" ]; then
        cat "$(reserve_file)" >>"$protected"
    fi
    listed_now "$listed"
    while IFS= read -r path; do
        has_line "$listed" "$path" || fail "the exclusion of $path is not in the configuration in effect; stop"
    done <"$protected"
    rm -f "$entries" "$listed"
    last_protection="$protected"
    printf '    %s: %s paths excluded (exclusions/%s.txt)\n' "$label" "$(grep -c . "$protected" || true)" "$label"
}

last_protection=""

# protected_wait SECONDS LABEL: waits, and protects the root again about
# every 10 s, so that an entry that appears while the agent runs gets its
# exclusion.
protected_wait() {
    local seconds="$1" label="$2" end
    end=$((SECONDS + seconds))
    while [ "$SECONDS" -lt "$end" ]; do
        sleep "$(( end - SECONDS < 10 ? end - SECONDS : 10 ))"
        protect_derived_data "$label" >/dev/null
    done
}

# Releases the reserve exclusion of step 15.
release_reserve() {
    local path listed
    [ -f "$(reserve_file)" ] || return 0
    IFS= read -r path <"$(reserve_file)"
    if ! change_exclusion remove "$path"; then
        [ "$exclusion_error" = exclusion_not_present ] \
            || fail "config exclusions remove $path was refused ($exclusion_error); stop"
    fi
    drop_own "$path"
    rm -f "$(reserve_file)"
    listed="$(mktemp "$out_dir/listed.XXXXXX")"
    listed_now "$listed"
    ! has_line "$listed" "$path" || fail "the reserve exclusion $path is still in effect; stop"
    rm -f "$listed"
    note "The reserve exclusion $path is released."
}

# Removes PATH from the list of own exclusions.
drop_own() {
    local kept kind path
    [ -f "$(own_exclusions)" ] || return 0
    kept="$(mktemp "$out_dir/own.XXXXXX")"
    while IFS=$'\t' read -r kind path; do
        [ "$path" = "$1" ] || printf '%s\t%s\n' "$kind" "$path" >>"$kept"
    done <"$(own_exclusions)"
    mv "$kept" "$(own_exclusions)"
}

# 0 when an agent runs with the state directory of the run: the agent of
# this run, or of an earlier run, or one that the owner started by hand.
# The command lines of the processes of the user name the state directory.
# A process holds the coordinator lock of the state directory, or the
# lock cannot be read: `agent status` gives `coordinator` other than
# `not_running`. A failed `ps` or `agent status` counts as running.
agent_running() {
    local command listing status_file coordinator
    if [ -n "$agent_pid" ] && kill -0 "$agent_pid" 2>/dev/null; then
        return 0
    fi
    listing="$(mktemp "${TMPDIR:-/tmp}/promotion-ps.XXXXXX")"
    if ! ps -x -ww -o command= >"$listing" 2>/dev/null; then
        rm -f "$listing"
        return 0
    fi
    local found=1
    while IFS= read -r command; do
        case "$command" in
            *svalnir-agent*" --state-dir $SVALNIR_STATE_DIR" | *svalnir-agent*" --state-dir $SVALNIR_STATE_DIR "*)
                found=0
                break ;;
        esac
    done <"$listing"
    rm -f "$listing"
    [ "$found" -eq 1 ] || return 0
    if [ -x "$svalnir" ] && [ -d "$SVALNIR_STATE_DIR" ]; then
        status_file="$(mktemp "${TMPDIR:-/tmp}/promotion-status.XXXXXX")"
        if ! "$svalnir" agent status --format json >"$status_file" 2>/dev/null </dev/null; then
            rm -f "$status_file"
            return 0
        fi
        coordinator="$(plutil -extract result.coordinator raw -o - "$status_file" 2>/dev/null || printf 'absent')"
        rm -f "$status_file"
        [ "$coordinator" = not_running ] || return 0
    fi
    return 1
}

# 0 when the process PID runs the executable svalnir-agent.
is_agent_process() {
    local comm
    comm="$(ps -p "$1" -o comm= 2>/dev/null)" || return 1
    [ "${comm##*/}" = svalnir-agent ]
}

# Removes each own exclusion, and only those. Keeps them while an agent runs
# with the state directory of the run. Keeps the reserve exclusion while
# step 17 has not released it, so that a later run from step 16 still
# protects the reserve units (D-22). Does not stop the script: it runs at the
# exit.
release_own_exclusions() {
    local kind path kept released
    [ -s "$(own_exclusions)" ] || return 0
    if agent_running; then
        printf 'xcode-promotion-run: an agent of the script still runs, so the exclusions of %s stay\n' \
            "$(own_exclusions)" >&2
        return 0
    fi
    kept="$(mktemp "$out_dir/own.XXXXXX")"
    released="$out_dir/exclusions/released-$(stamp).txt"
    : >"$released"
    while IFS=$'\t' read -r kind path; do
        if [ "$kind" = reserve ] && [ -f "$(reserve_file)" ]; then
            printf 'xcode-promotion-run: the reserve exclusion %s stays until step 17\n' "$path" >&2
            printf '%s\t%s\n' "$kind" "$path" >>"$kept"
            continue
        fi
        if change_exclusion remove "$path" || [ "$exclusion_error" = exclusion_not_present ]; then
            printf '%s\n' "$path" >>"$released"
        else
            printf 'xcode-promotion-run: config exclusions remove %s was refused (%s); it stays\n' \
                "$path" "$exclusion_error" >&2
            printf '%s\t%s\n' "$kind" "$path" >>"$kept"
        fi
    done <"$(own_exclusions)"
    mv "$kept" "$(own_exclusions)"
    printf '%s released the exclusions in %s\n' "$(utc)" "$released" >>"$out_dir/manual-steps.txt"
}

# Escapes a TOML basic string.
toml_string() {
    local text="${1//\\/\\\\}"
    printf '%s' "${text//\"/\\\"}"
}

# Appends [protections].excluded_paths and [disk_guard.exclusions].paths
# with each exclusion of the configuration in effect to the document FILE,
# and verifies that the document has each path of the last protection.
append_exclusions() {
    local file="$1" listing all automatic path
    listing="$(mktemp "$out_dir/listing.XXXXXX")"
    all="$(mktemp "$out_dir/all.XXXXXX")"
    automatic="$(mktemp "$out_dir/automatic.XXXXXX")"
    list_exclusions "$listing"
    listed_paths "$listing" manual_and_automatic >"$all"
    listed_paths "$listing" automatic >"$automatic"
    {
        printf '\n[protections]\nexcluded_paths = [\n'
        while IFS= read -r path; do
            printf '    "%s",\n' "$(toml_string "$path")"
        done <"$all"
        printf ']\n'
        if [ -s "$automatic" ]; then
            printf '\n[disk_guard.exclusions]\npaths = [\n'
            while IFS= read -r path; do
                printf '    "%s",\n' "$(toml_string "$path")"
            done <"$automatic"
            printf ']\n'
        fi
    } >>"$file"
    if [ -f "$(own_exclusions)" ]; then
        while IFS=$'\t' read -r _ path; do
            grep -Fxq -- "    \"$(toml_string "$path")\"," "$file" \
                || fail "the document $file does not have the exclusion $path; stop"
        done <"$(own_exclusions)"
    fi
    rm -f "$listing" "$all" "$automatic"
}

# --- Plans ------------------------------------------------------------------

# Stops the script when RELATIVE (a path below the DerivedData root) has an
# empty, ".", or ".." component, or when an existing component of it is a
# symbolic link: a later check of its first component would then not name
# the directory that a move or a removal reaches.
check_relative() {
    local relative="$1" rest component path="$derived_data"
    case "$relative" in
        '' | /* | */ | *//*) fail "the path $relative below the DerivedData root is not a plain relative path; stop" ;;
    esac
    rest="$relative"
    while [ -n "$rest" ]; do
        component="${rest%%/*}"
        if [ "$component" = "$rest" ]; then rest=""; else rest="${rest#*/}"; fi
        case "$component" in
            '' | . | ..) fail "the path $relative below the DerivedData root has the component '$component'; stop" ;;
        esac
        path="$path/$component"
        [ ! -L "$path" ] || fail "the path $relative below the DerivedData root has the symbolic link $path; stop"
    done
}

# Stops the script when a target of the plan FILE is not in a fixture
# directory, or is in the reserve directory while its exclusion is held.
# Sets plan_target_count. Call it directly, never in a command
# substitution, so that a stop stops the script.
plan_target_count=0
check_plan_targets() {
    local file="$1" index=0 kind encoding relative name path reserve="" count base bytes items
    plan_target_count=0
    plan_fitting_count=0
    [ -f "$(reserve_file)" ] && IFS= read -r reserve <"$(reserve_file)"
    count="$(plutil -extract result.explanation.targets raw -expect array -o - "$file" 2>/dev/null)" \
        || fail "$file: cannot read the targets of the plan; stop"
    [ "$count" -le 4096 ] && [ "$count" = "$(json_value "$file" result.explanation.totals.targets)" ] \
        || fail "$file: invalid target count; stop"
    [ "$(json_value "$file" result.explanation.mode.mode)" = evict ] \
        || fail "$file: expected an eviction plan; stop"
    if [ "$count" -gt 0 ]; then
        [ "$(json_value "$file" result.discovery.complete)" = true ] \
            || fail "$file: discovery is incomplete; stop"
        [ "$(json_value "$file" result.explanation.plan.plan_id)" != absent ] \
            && [[ "$(json_value "$file" result.explanation.plan.digest)" =~ ^sha256:[0-9a-f]{64}$ ]] \
            || fail "$file: missing plan identifier or digest; stop"
    fi
    while [ "$index" -lt "$count" ]; do
        base="result.explanation.targets.$index"
        kind="$(json_value "$file" "$base.kind")"
        [ "$kind" = file ] || fail "$file: target $index is not a file target; stop"
        encoding="$(json_value "$file" "result.explanation.targets.$index.relative_entry.encoding")"
        relative="$(json_value "$file" "result.explanation.targets.$index.relative_entry.value")"
        [ "$encoding" = utf8 ] || fail "$file: target $index has a path that is not UTF-8; stop"
        check_relative "$relative"
        name="${relative%%/*}"
        fixture_in_scope "$name" \
            || fail "$file: the target $relative is not in a fixture directory; stop before an apply"
        [ "$derived_data/$name" != "$reserve" ] \
            || fail "$file: the target $relative is in the reserve directory; stop"
        path="$(json_value "$file" "$base.path.value")"
        [ "$(json_value "$file" "$base.path.encoding")" = utf8 ] && [ "$path" = "$derived_data/$relative" ] \
            || fail "$file: the path of $relative does not match its fixture; stop"
        [ "$(json_value "$file" "$base.rule.id")" = "$RULE" ] && [ "$(json_value "$file" "$base.rule.revision")" = r4 ] \
            || fail "$file: unexpected rule or revision for $relative; stop"
        if [ "$mode" = orphan ]; then
            [ "$name" = "$relative" ] || fail "$file: $relative is not an orphan fixture; stop"
        else
            case "${relative#*/}" in
                Build/Products | Build/Intermediates.noindex | Index.noindex) ;;
                *) fail "$file: $relative is not a reviewed project unit; stop" ;;
            esac
        fi
        items="$(plutil -extract "$base.admission_charge.items" raw -expect integer -o - "$file" 2>/dev/null)" \
            || fail "$file: missing item count for $relative; stop"
        bytes="$(plutil -extract "$base.admission_charge.work_bytes" raw -expect integer -o - "$file" 2>/dev/null)" \
            || fail "$file: missing work bytes for $relative; stop"
        [ "$items" -gt 0 ] && [ "$items" -le 100000 ] && [ "$bytes" -ge 0 ] && [ "$bytes" -le 21474836480 ] \
            || fail "$file: $relative exceeds the r4 unit limits or has an invalid charge; stop"
        if [ "$items" -le "$BATCH_ITEMS" ] && [ "$bytes" -le "$BATCH_BYTES" ]; then
            plan_fitting_count=$((plan_fitting_count + 1))
        fi
        index=$((index + 1))
    done
    plan_target_count="$index"
}

check_auto_batch() {
    [ "$plan_fitting_count" -gt 0 ] \
        || fail "step 20: none of the $plan_target_count units fits a batch ($BATCH_BYTES bytes and $BATCH_ITEMS entries); automatic case not run"
    note "Step 20: $plan_fitting_count of $plan_target_count units fit a batch ($BATCH_BYTES bytes and $BATCH_ITEMS entries)."
}

# 0 when the plan FILE has a target in the directory NAME of the root.
plan_has_target_in() {
    local index=0 relative
    while relative="$(plutil -extract "result.explanation.targets.$index.relative_entry.value" raw -o - "$1" 2>/dev/null)"; do
        [ "${relative%%/*}" = "$2" ] && return 0
        index=$((index + 1))
    done
    return 1
}

plan() {
    protect_derived_data "$1"
    if [ "$(current_revision)" = none ]; then
        write_base_config
        apply_config "$1-initial-config" "$out_dir/config.toml"
    fi
    record "$1" json "$svalnir" clean plan --mode evict --rule "$RULE" --format json \
        || fail "$1: plan command failed; read $1.json and $1.err"
    check_plan_targets "$out_dir/$1.json"
    printf '    plan_id %s, targets %s, discovery.complete %s\n' \
        "$(json_value "$out_dir/$1.json" result.explanation.plan.plan_id)" \
        "$plan_target_count" \
        "$(json_value "$out_dir/$1.json" result.discovery.complete)"
}

# apply NAME PLAN_NAME PLAN_ID: protects the root again, checks the targets
# of the plan again, and applies it with the question on the terminal.
apply() {
    protect_derived_data "$1-protection"
    check_plan_targets "$out_dir/$2.json"
    [ "$plan_target_count" -gt 0 ] && [ "$(json_value "$out_dir/$2.json" result.explanation.plan.plan_id)" = "$3" ] \
        || fail "$2: no targets or a different plan identifier; stop"
    record_interactive "$1" json "$svalnir" clean apply --plan "$3" --only-modes evict \
        --digest "$(json_value "$out_dir/$2.json" result.explanation.plan.digest)" --format json || true
}

# Adds each fixture directory of the DerivedData root to the manifest, with
# no exclusion.
classify_root() {
    local entries name
    entries="$(mktemp "$out_dir/entries.XXXXXX")"
    root_entries >"$entries"
    while IFS= read -r name; do
        [ -n "$name" ] || continue
        is_fixture_directory "$name" || true
    done <"$entries"
    rm -f "$entries"
}

# --- Builds -----------------------------------------------------------------

run_build() {
    if command -v build-gate >/dev/null 2>&1 && [ "${BUILD_GATE_HELD:-0}" != 1 ]; then
        build-gate -- "$@"
    else
        "$@"
    fi
}

check_build_fixture() {
    if [ ! -d "$1" ] || [ -L "$1" ] || ! project_is_marked "$1"; then
        fail "not a marked fixture project of this run: $1"
    fi
    case "$(resolved "$1")/" in
        "$(resolved "$derived_data")/"*) fail "the fixture project is inside DerivedData: $1" ;;
    esac
}

# build NAME_PREFIX LINE ACTION...: one xcodebuild of a listed project.
build_project() {
    local prefix="$1" line="$2" name path scheme destination
    shift 2
    IFS='|' read -r name path scheme destination _ <<<"$line"
    check_build_fixture "$path"
    record "$prefix-$name" txt run_build /usr/bin/time -p xcodebuild -jobs 4 -project "$path" -scheme "$scheme" \
        -destination "$destination" "$@" || fail "fixture build failed: $prefix-$name"
}

# each_project ROLE PREFIX ACTION...: builds each project of the role ROLE;
# the role "main" is the main projects and the reserve project.
each_project() {
    local role="$1" prefix="$2" lines line
    shift 2
    lines="$(mktemp "$out_dir/lines.XXXXXX")"
    if [ "$role" = main ]; then
        { role_lines ""; role_lines reserve; } >"$lines"
    else
        role_lines "$role" >"$lines"
    fi
    while IFS= read -r line; do
        build_project "$prefix" "$line" "$@"
    done <"$lines"
    rm -f "$lines"
}

# Starts a build of the first project in the background and waits until its
# build database exists. Sets long_build_pid.
long_build_pid=""
start_long_build() {
    local prefix="$1" name path scheme destination directory waited=0
    IFS='|' read -r name path scheme destination _ <<<"$(first_project_line)"
    manual "Step ${prefix#step}: change one source file of the project $name, so that its next build takes more than one minute. Do not clean the project: a clean removes its units."
    check_build_fixture "$path"
    directory="$(fixture_directory_of "$path")" || fail "$prefix: missing fixture directory"
    printf '$ run_build xcodebuild -jobs 4 -project %q -scheme %q -destination %q build\n# started at %s\n' \
        "$path" "$scheme" "$destination" "$(utc)" >"$out_dir/$prefix-build.cmd"
    run_build xcodebuild -jobs 4 -project "$path" -scheme "$scheme" -destination "$destination" build \
        </dev/null >"$out_dir/$prefix-build.txt" 2>"$out_dir/$prefix-build.err" &
    long_build_pid=$!
    while [ "$waited" -lt 120 ]; do
        kill -0 "$long_build_pid" 2>/dev/null || fail "$prefix: fixture build ended before the activity check"
        if find "$directory" -path '*/XCBuildData/build.db' -newer "$out_dir/$prefix-build.cmd" \
            2>/dev/null | grep . >/dev/null; then
            break
        fi
        sleep 1
        waited=$((waited + 1))
    done
    if [ "$waited" -ge 120 ]; then
        fail "$prefix: no fixture build database changed in 120 s; activity case not run"
    fi
}

finish_long_build() {
    local prefix="$1" pid="$2" status=0
    wait "$pid" || status=$?
    long_build_pid=""
    printf '# ended at %s\n# exit status: %s\n' "$(utc)" "$status" >>"$out_dir/$prefix-build.cmd"
    [ "$status" -eq 0 ] || fail "$prefix: fixture build failed"
}

# --- Steps ------------------------------------------------------------------

step2() {
    record step02-sw_vers txt sw_vers || true
    record step02-xcodebuild-version txt xcodebuild -version || true
    record step02-xcode-select txt xcode-select -p || true
    record step02-diskutil txt diskutil info /System/Volumes/Data || true
    record step02-git-head txt git -C "$repo_root" rev-parse HEAD || true
    record step02-git-status txt git -C "$repo_root" status --short --branch || true
    record step02-hardware txt sysctl -n hw.model machdep.cpu.brand_string hw.memsize || true
    record step02-run-id txt printf '%s\n' "$run_id"
}

step3() {
    manual "Step 3: on a branch, set the lifecycle state of the layout derived-data-project-v1 in crates/svalnir-agent/src/rules/xcode.rs to automatic_eviction_validated, with the record_id of the record as its reference. Commit it on that branch. Do not merge it."
    record step03-lifecycle txt grep -n 'AutomaticEvictionValidated' "$repo_root/crates/svalnir-agent/src/rules/xcode.rs" || true
    record step03-revision txt git -C "$repo_root" rev-parse HEAD || true
    (cd "$repo_root" && record step03-check txt run_build scripts/check.sh) || fail "step 3: checks failed"
    (cd "$repo_root" && record step03-build txt run_build cargo build --release --jobs 2 --locked --workspace --bins --target-dir "$repo_root/target") \
        || fail "step 3: release build failed"
    if ! cmp -s "$svalnir" "$repo_root/target/release/svalnir" || ! cmp -s "$svalnir_agent" "$repo_root/target/release/svalnir-agent"; then
        fail "step 3: --bin differs from the build of this run"
    fi
    record step03-shasum txt shasum -a 256 "$svalnir" "$svalnir_agent"
}

step4() {
    note "Step 4: SVALNIR_STATE_DIR=$SVALNIR_STATE_DIR for each command of the script."
    record step04-state-dir txt printf '%s\n' "$SVALNIR_STATE_DIR"
}

step5() {
    local line name path _rest
    manual "Step 5: make the disposable Xcode projects of the projects file outside the DerivedData root: an application for macOS and one for an iOS simulator, each with a unit test target and a Swift package dependency, and the reserve project. Put the file $FIXTURE_MARKER_NAME with the line '$run_id' in the folder of each .xcodeproj. Do not set a custom DerivedData location."
    : >"$out_dir/step05-fixture-manifest.txt"
    while IFS= read -r line; do
        IFS='|' read -r name path _rest <<<"$line"
        [ -d "$path" ] || fail "the project $name does not exist: $path"
        project_is_marked "$path" \
            || fail "the folder of the project $name has no $FIXTURE_MARKER_NAME with the run identifier $run_id"
        printf '%s %s\n' "$name" "$path" >>"$out_dir/step05-fixture-manifest.txt"
        find "$(dirname "$path")" -maxdepth 2 -print >>"$out_dir/step05-fixture-manifest.txt"
    done < <(role_lines ""; role_lines reserve)
}

step6() {
    each_project main step06-debug -configuration Debug build
    each_project main step06-release -configuration Release build
    each_project main step06-test test
    manual "Step 6: open each project in Xcode and wait until the indexing ends. Then quit Xcode."
}

step7() {
    local directory index=0
    while IFS= read -r directory; do
        index=$((index + 1))
        record "step07-find-$index" txt find "$directory" -mindepth 1 -maxdepth 3 -print || true
    done < <(project_directories)
    note "Step 7: compare each child of Build/Products, Build/Intermediates.noindex, and Index.noindex in step07-find-*.txt with the allow-list of docs/CLEANUP_RULES.md section 11. Write each difference in allow_list_observations."
}

step8() {
    local directory index=0
    while IFS= read -r directory; do
        index=$((index + 1))
        record "step08-info-$index" txt plutil -p "$directory/info.plist" || true
        record "step08-lint-$index" txt plutil -lint "$directory/info.plist" || true
        record "step08-type-$index" txt file "$directory/info.plist" || true
    done < <(project_directories)
}

step9() {
    local pid
    start_long_build step09
    pid="$long_build_pid"
    plan step09-plan
    record step09-build-database txt find "$(fixture_directory_of "$(first_project_line | cut -d'|' -f2)")" \
        -path '*/XCBuildData/*' -name 'build.db*' -print || true
    finish_long_build step09 "$pid"
    note "Step 9: examine whether the lock query finds a lock when no producer process is in the inventory. If it cannot be examined, write the limit in the record."
}

step10() {
    manual "Step 10: open one fixture project in Xcode and leave Xcode idle on it."
    plan step10-plan
    manual "Step 10: quit Xcode."
}

step11() {
    each_project main step11-build -configuration Debug build
    plan step11-plan
}

step12() {
    local directory index=0
    while IFS= read -r directory; do
        index=$((index + 1))
        record "step12-ages-$index" txt find "$directory" -mindepth 0 -maxdepth 2 -exec stat -f '%Sm %Sc %N' {} \; || true
    done < <(project_directories)
    if [ "$last_step" -gt 12 ]; then
        note "Step 12: wait 14 days with no build of a fixture project and with no fixture project open in Xcode, then run the script again with --steps 13-24. The script stops here."
        exit 0
    fi
}

write_base_config() {
    printf 'schema_version = 1\n' >"$out_dir/config.toml"
    append_exclusions "$out_dir/config.toml"
}

step13() {
    write_base_config
    record step13-validate json "$svalnir" config validate --config "$out_dir/config.toml" --format json || true
    apply_config step13-apply "$out_dir/config.toml"
}

step14() {
    plan step14-plan
}

step15() {
    local line name path _rest directory unit reserve
    IFS='|' read -r name path _rest <<<"$(first_project_line)"
    directory="$(fixture_directory_of "$path")" || fail "step 15: the project $name has no fixture directory"
    unit="$directory/Build/Products/Debug"
    check_relative "${unit#"$derived_data"/}"
    [ -d "$unit" ] || fail "step 15: $unit is not a directory"
    mkdir -p "$unit/Fixture.app.dSYM" "$unit/Fixture.xcarchive"
    printf 'fixture\n' >"$unit/fixture.mobileprovision"
    [ -L "$unit/fixture-link" ] || ln -s /usr/bin/true "$unit/fixture-link"
    printf 'fixture\n' >"$unit/fixture-hard-link-source"
    [ -e "$unit/fixture-hard-link" ] || ln "$unit/fixture-hard-link-source" "$unit/fixture-hard-link"
    note "Step 15: exclusion fixtures below the accepted child $unit of the unit Build/Products: a .dSYM directory, an .xcarchive directory, a .mobileprovision file, a symbolic link, and a hard-linked file. The new entries also make the unit younger than 14 days; write each reason that the plan gives for the unit."
    record step15-fixtures txt find "$unit" -maxdepth 1 -print || true

    # The reserve project (D-22): its aged units stay for steps 17 and 18.
    reserve="$(fixture_directory_of "$(reserve_project_path)")" \
        || fail "step 15: the reserve project has no fixture directory"
    if ! plan_has_target_in "$out_dir/step14-plan.json" "${reserve##*/}"; then
        note "Step 15: the plan of step 14 has no target in the reserve directory $reserve; steps 17 and 18 can then have no target. Write that in the record."
    fi
    add_exclusion reserve "$reserve"
    printf '%s\n' "$reserve" >"$(reserve_file)"
    note "Step 15: the reserve directory $reserve has an exclusion until step 17."
    plan step15-plan
}

step16() {
    local plan_id index=0 relative target moved
    plan step16-plan
    plan_id="$(json_value "$out_dir/step16-plan.json" result.explanation.plan.plan_id)"
    relative="$(json_value "$out_dir/step16-plan.json" "result.explanation.targets.$index.relative_entry.value")"
    [ "$plan_id" != absent ] && [ "$relative" != absent ] || fail "step 16: the plan has no target"
    # check_plan_targets of plan accepted each target: it is in a fixture
    # directory that is not the reserve directory. The move below is not a
    # step of a plan, so the script checks the target again.
    target="$derived_data/$relative"
    case "$relative" in
        ?*/?*) ;;
        *) fail "step 16: the target $relative is not a unit below a project directory" ;;
    esac
    check_relative "$relative"
    is_fixture_directory "${relative%%/*}" || fail "step 16: the target $relative is not in a fixture directory"
    [ ! -f "$(reserve_file)" ] || [ "$derived_data/${relative%%/*}" != "$(cat "$(reserve_file)")" ] \
        || fail "step 16: the target $relative is in the reserve directory"
    [ -d "$target" ] && [ ! -L "$target" ] || fail "step 16: the target $target is not a directory"
    moved="$HOME/svalnir-validation-moved-unit-$run_id"
    [ ! -e "$moved" ] && [ ! -L "$moved" ] || fail "step 16: $moved exists"
    mv "$target" "$moved"
    mkdir "$target"
    printf 'replacement\n' >"$target/replacement.txt"
    note "Step 16: the target $target was moved to $moved, and a directory with one file was made at its name."
    apply step16-apply step16-plan "$plan_id"
    record step16-find txt find "$target" "$moved" -maxdepth 1 -print || true
}

step17() {
    local plan_id pid
    release_reserve
    plan step17-plan
    plan_id="$(json_value "$out_dir/step17-plan.json" result.explanation.plan.plan_id)"
    if [ "$plan_id" = absent ]; then
        note "Step 17: no plan: no aged unit is left, also not in the reserve project (D-22). Step 17 did not run; write that in the record."
        return 0
    fi
    start_long_build step17
    pid="$long_build_pid"
    apply step17-apply step17-plan "$plan_id"
    finish_long_build step17 "$pid"
}

step18() {
    local plan_id directory index=0
    plan step18-plan
    plan_id="$(json_value "$out_dir/step18-plan.json" result.explanation.plan.plan_id)"
    if [ "$plan_id" = absent ]; then
        note "Step 18: no plan: no aged unit is left (D-22). Step 18 did not run; write that in the record."
        record step18-history json "$svalnir" history --format json || true
        return 0
    fi
    apply step18-apply step18-plan "$plan_id"
    record step18-history json "$svalnir" history --format json || true
    while IFS= read -r directory; do
        index=$((index + 1))
        record "step18-find-$index" txt find "$directory" -mindepth 1 -maxdepth 2 -print || true
    done < <(project_directories)
}

step19() {
    each_project main step19-debug -configuration Debug build
    each_project main step19-test test
    manual "Step 19: open each fixture project in Xcode, write the time until the indexing ends, then quit Xcode. The times of the builds are in step19-*.err (time -p writes them to the standard error)."
    if [ "$last_step" -gt 19 ]; then
        note "Step 19 made new units. Run --orphan for the orphan layout, then wait 14 days with no build of a fixture project and with no fixture project open in Xcode, then run the script again with --steps 20-24 (D-22). The script stops here."
        exit 0
    fi
}

# The available capacity of the data volume in bytes, from status.
available_bytes() {
    local value
    value="$(json_value "$1" result.disk.available.value)"
    case "$value" in
        '' | *[!0-9]*) fail "status has no number at result.disk.available.value (value: $value)" ;;
    esac
    printf '%s\n' "$value"
}

# write_auto_config FILE AVAILABLE RECLAIM_OFFSET_GIB: the configuration of
# steps 20 and 22. RECLAIM_OFFSET_GIB is added to the available capacity
# (negative for step 20).
write_auto_config() {
    local file="$1" available="$2" offset="$3" gib=1073741824 warn reclaim recover
    warn=$(((available / gib) + 10))
    reclaim=$(((available / gib) + offset))
    recover=$(((available / gib) + 20))
    [ "$reclaim" -gt 2 ] || fail "the available capacity is too small for the thresholds"
    cat >"$file" <<EOF
schema_version = 1

[disk_guard]
enabled = true
volumes = ["startup-data"]
approved_rules = ["$RULE"]
automatic_mode = "permanent"
batch_limit = "${BATCH_BYTES}B"
batch_item_limit = $BATCH_ITEMS
emergency_below = "1GiB"
reclaim_below = "${reclaim}GiB"
warn_below = "${warn}GiB"
recover_above = "${recover}GiB"

[memory_guard]
enabled = false
EOF
    append_exclusions "$file"
}

# The revision in effect: the revision of the last change of the script
# (revision.txt in the output directory).
current_revision() {
    if [ -f "$out_dir/revision.txt" ]; then cat "$out_dir/revision.txt"; else printf 'none\n'; fi
}

# apply_config NAME FILE: config apply with the revision in effect as the
# expected revision; keeps the new revision in revision.txt and verifies
# the exclusions of the last protection.
apply_config() {
    local revision listed path
    record "$1" json "$svalnir" config apply --config "$2" \
        --expected-revision "$(current_revision)" --format json || true
    revision="$(json_value "$out_dir/$1.json" result.report.revision.revision_id)"
    [ "$revision" != absent ] || fail "$1: config apply gave no revision; read $1.json and $1.err"
    printf '%s\n' "$revision" >"$out_dir/revision.txt"
    listed="$(mktemp "$out_dir/listed.XXXXXX")"
    listed_now "$listed"
    if [ -f "$(own_exclusions)" ]; then
        while IFS=$'\t' read -r _ path; do
            has_line "$listed" "$path" || fail "$1: the exclusion $path is not in effect after the apply; stop"
        done <"$(own_exclusions)"
    fi
    if [ -n "$last_protection" ] && [ -f "$last_protection" ]; then
        while IFS= read -r path; do
            has_line "$listed" "$path" || fail "$1: the exclusion $path is not in effect after the apply; stop"
        done <"$last_protection"
    fi
    rm -f "$listed"
}

enable_disk_guard() {
    verify_automatic_root
    record "$1" json "$svalnir" policy enable disk-guard --accept-permanent-eviction \
        --expected-revision "$(current_revision)" --format json \
        || fail "$1: policy enable failed; read $1.json and $1.err"
    guard_enabled=1
}

step20() {
    local available
    plan step20-preflight
    check_auto_batch
    record step20-status json "$svalnir" status --format json || true
    available="$(available_bytes "$out_dir/step20-status.json")"
    write_auto_config "$out_dir/config-step20.toml" "$available" -5
    record step20-validate json "$svalnir" config validate --config "$out_dir/config-step20.toml" --format json || true
    apply_config step20-apply "$out_dir/config-step20.toml"
    enable_disk_guard step20-enable
}

agent_pid_file() {
    printf '%s/agent.pid' "$out_dir"
}

step21() {
    verify_automatic_root
    ! agent_running || fail "step 21: an agent already runs with the state directory $SVALNIR_STATE_DIR; stop it first"
    printf '$ %q --foreground --state-dir %q\n# started at %s\n' "$svalnir_agent" "$SVALNIR_STATE_DIR" "$(utc)" \
        >"$out_dir/step21-agent.cmd"
    "$svalnir_agent" --foreground --state-dir "$SVALNIR_STATE_DIR" 2>"$out_dir/step21-agent.err" </dev/null &
    agent_pid=$!
    printf '%s\n' "$agent_pid" >"$(agent_pid_file)"
    sleep 2
    kill -0 "$agent_pid" 2>/dev/null || fail "step 21: the agent stopped at once; read step21-agent.err"
    note "Step 21: the agent runs with PID $(cat "$(agent_pid_file)"), with no service. Waiting 150 s for two sample intervals and the discovery."
    protected_wait 150 step21-wait
    record step21-agent-status json "$svalnir" agent status --format json || true
    record step21-history json "$svalnir" history --format json || true
}

step22() {
    local available directory index=0
    record step22-status json "$svalnir" status --format json || true
    available="$(available_bytes "$out_dir/step22-status.json")"
    write_auto_config "$out_dir/config-step22.toml" "$available" 5
    apply_config step22-apply "$out_dir/config-step22.toml"
    enable_disk_guard step22-enable
    note "Step 22: waiting 180 s for sustain_for and the first batch."
    protected_wait 180 step22-wait
    record step22-agent-status json "$svalnir" agent status --format json || true
    record step22-history json "$svalnir" history --format json || true
    while IFS= read -r directory; do
        index=$((index + 1))
        record "step22-find-$index" txt find "$directory" -mindepth 1 -maxdepth 2 -print || true
    done < <(project_directories)
}

step23() {
    local pid available directory index=0
    note "Step 23: the units that step 22 did not remove are the candidates of this step. When step 22 removed each unit, no unit is eligible, and this step does not show the producer check; write that in the record."
    record step23-disable json "$svalnir" policy disable disk-guard --format json || true
    record step23-status json "$svalnir" status --format json || true
    available="$(available_bytes "$out_dir/step23-status.json")"
    write_auto_config "$out_dir/config-step23-advisory.toml" "$available" -5
    apply_config step23-apply-advisory "$out_dir/config-step23-advisory.toml"
    enable_disk_guard step23-enable-advisory
    note "Step 23: waiting 150 s so that the discovery of the advisory band runs again."
    protected_wait 150 step23-wait
    start_long_build step23
    pid="$long_build_pid"
    protect_derived_data step23-protection
    write_auto_config "$out_dir/config-step23.toml" "$available" 5
    apply_config step23-apply "$out_dir/config-step23.toml"
    enable_disk_guard step23-enable
    protected_wait 60 step23-wait-reclaim
    record step23-agent-status json "$svalnir" agent status --format json || true
    record step23-history json "$svalnir" history --format json || true
    while kill -0 "$pid" 2>/dev/null; do
        protected_wait 10 step23-wait-build
    done
    finish_long_build step23 "$pid"
    while IFS= read -r directory; do
        index=$((index + 1))
        record "step23-find-$index" txt find "$directory" -mindepth 1 -maxdepth 2 -print || true
    done < <(project_directories)
}

step24() {
    local pid status=0
    [ -n "$agent_pid" ] || fail "step 24: this run of the script did not start the agent (step 21); stop that agent with Control-C"
    pid="$agent_pid"
    is_agent_process "$pid" || fail "step 24: the process $pid is not the agent of step 21"
    record step24-disable json "$svalnir" policy disable disk-guard --format json || true
    guard_enabled=0
    kill -INT "$pid" || fail "step 24: SIGINT to $pid failed"
    wait "$pid" 2>/dev/null || status=$?
    agent_pid=""
    printf '# ended at %s\n# exit status: %s\n' "$(utc)" "$status" >>"$out_dir/step21-agent.cmd"
    note "Step 24: the agent exited with status $status after SIGINT (the status is known only when this run of the script started the agent)."
    record step24-agent-status json "$svalnir" agent status --format json || true
    note "Step 24: after the record is complete, remove the run marker $run_marker, the fixture projects, the moved unit of step 16, and the state directory $SVALNIR_STATE_DIR. The script removes its exclusions now."
}

# The orphan layout derived-data-orphan-v1 (section 13, "Orphan layout").
run_orphan() {
    local plan_id line name path _rest
    [ -n "$(role_lines orphan)" ] || fail "--orphan needs the projects with the role orphan in the projects file"
    while IFS= read -r line; do
        IFS='|' read -r name path _rest <<<"$line"
        project_is_marked "$path" \
            || fail "the folder of the orphan project $name has no $FIXTURE_MARKER_NAME with the run identifier $run_id"
    done < <(role_lines orphan)
    each_project orphan orphan-build -configuration Debug build
    # This protection adds the directories of the orphan projects to the
    # manifest while their project folders and markers exist.
    protect_derived_data orphan-after-build
    manual "Orphan layout: make the four orphans of section 13 from the orphan projects only. Remove the source folder of the first orphan project (do not empty the Trash: it can have data of the owner). Eject the external disk of the second. Change one file in SourcePackages/checkouts of the third, then remove its source folder. Remove the source folder of the fourth, and keep its SourcePackages/checkouts and SourcePackages/repositories clean."
    plan orphan-plan-1
    plan orphan-plan-2
    plan_id="$(json_value "$out_dir/orphan-plan-2.json" result.explanation.plan.plan_id)"
    [ "$plan_id" != absent ] || fail "orphan: the second plan has no plan_id"
    manual "Orphan layout: connect the external disk of the second orphan project, and restore the first orphan project from a copy."
    apply orphan-apply orphan-plan-2 "$plan_id"
    local entry index=0
    while IFS=$'\t' read -r entry _; do
        index=$((index + 1))
        record "orphan-find-$index" txt find "$derived_data/$entry" -mindepth 0 -maxdepth 1 -print || true
    done <"$(manifest)"
}

# --- Self-test --------------------------------------------------------------

# make_fixture_directory NAME WORKSPACE: a directory of the fixture root
# with an info.plist that names WORKSPACE.
make_fixture_directory() {
    mkdir -p "$derived_data/$1/Build/Products/Debug"
    plutil -create xml1 "$derived_data/$1/info.plist"
    plutil -insert WorkspacePath -string "$2" "$derived_data/$1/info.plist"
}

# make_fixture_project NAME [RUN_ID]: a project folder with a marker of the
# run RUN_ID; with no RUN_ID, no marker.
make_fixture_project() {
    mkdir -p "$self_test_dir/projects/$1/$1.xcodeproj"
    if [ "$#" -gt 1 ]; then
        printf '%s\n' "$2" >"$self_test_dir/projects/$1/$FIXTURE_MARKER_NAME"
    fi
}

# expect_same LABEL EXPECTED ACTUAL: compares two sorted lists.
expect_same() {
    if ! diff <(LC_ALL=C sort "$2") <(LC_ALL=C sort "$3") >"$self_test_dir/diff.txt"; then
        printf 'self-test: %s differs (< expected, > actual):\n' "$1" >&2
        cat "$self_test_dir/diff.txt" >&2
        exit 1
    fi
    printf 'self-test: %s: ok\n' "$1"
}

# expect_stop LABEL TEXT COMMAND...: the command stops with a message that
# has TEXT.
expect_stop() {
    local label="$1" text="$2" status
    shift 2
    set +e
    ( "$@" ) >"$self_test_dir/stop.out" 2>"$self_test_dir/stop.err"
    status=$?
    set -e
    if [ "$status" -eq 0 ] || ! grep -Fq -- "$text" "$self_test_dir/stop.err"; then
        printf 'self-test: %s: expected a stop with "%s", got exit status %s:\n' "$label" "$text" "$status" >&2
        cat "$self_test_dir/stop.err" >&2
        exit 1
    fi
    printf 'self-test: %s: ok (stopped)\n' "$label"
}

test_target() {
    printf '{"kind":"file","relative_entry":{"encoding":"utf8","value":"%s"},"path":{"encoding":"utf8","value":"%s/%s"},"rule":{"id":"%s","revision":"r4"},"admission_charge":{"items":%s,"work_bytes":%s}}' \
        "$1" "$derived_data" "$1" "$RULE" "$2" "$3"
}

test_plan() {
    printf '{"result":{"discovery":{"complete":true},"explanation":{"mode":{"mode":"evict"},"plan":{"plan_id":"fixture","digest":"sha256:%064d"},"targets":[%s],"totals":{"targets":%s}}}}\n' 0 "$1" "$2"
}

test_isolated_root() {
    local derived_data="$self_test_dir/Isolated" automatic_root_snapshot=""
    make_fixture_directory Main-aaaa "$self_test_dir/projects/Main/Main.xcodeproj"
    mkdir "$derived_data/ModuleCache.noindex"
    verify_automatic_root
    verify_automatic_root
    make_fixture_directory Foreign-bbbb "$self_test_dir/other/Foreign.xcodeproj"
    expect_stop "a foreign project after the first check" "outside the fixture manifest" verify_automatic_root
    local other="$self_test_dir/Changed"
    mkdir "$other"
    mv "$derived_data/Foreign-bbbb" "$other/"
    mv "$derived_data/Main-aaaa" "$other/"
    make_fixture_directory Main-aaaa "$self_test_dir/projects/Main/Main.xcodeproj"
    expect_stop "a replaced fixture" "fixture directories changed" verify_automatic_root
}

test_resumed_run() {
    local svalnir_agent="$self_test_dir/run-marker"
    printf '%s\n' "$run_id" >"$out_dir/step02-run-id.txt"
    shasum -a 256 "$svalnir" "$svalnir_agent" >"$out_dir/step03-shasum.txt"
    printf '%s\n' "$SVALNIR_STATE_DIR" >"$out_dir/step04-state-dir.txt"
    verify_resumed_run
    svalnir_agent="$out_dir/step04-state-dir.txt"
    expect_stop "a changed executable" "executables do not match" verify_resumed_run
}

self_test_cleanup() {
    [ -n "${self_test_dir:-}" ] || return 0
    chmod -R u+rwx "$self_test_dir" 2>/dev/null || true
    rm -rf "$self_test_dir"
}

self_test() {
    [ "$(id -u)" -ne 0 ] || fail "the superuser cannot run the self-test"
    [ -x "$svalnir" ] || fail "--self-test needs the svalnir executable of --bin (not found: $svalnir)"
    self_test_dir="$(mktemp -d "${TMPDIR:-/tmp}/svalnir-promotion-self-test.XXXXXX")"
    self_test_dir="$(cd "$self_test_dir" && pwd -P)"
    trap self_test_cleanup EXIT
    out_dir="$self_test_dir/out"
    derived_data="$self_test_dir/DerivedData"
    run_marker="$self_test_dir/run-marker"
    projects_file="$self_test_dir/projects.txt"
    export SVALNIR_STATE_DIR="$self_test_dir/state"
    mkdir -p "$out_dir" "$derived_data"
    printf 'self-test-run\n' >"$run_marker"
    load_run_id

    local expected="$self_test_dir/expected.txt" listed="$self_test_dir/listed.txt" before="$self_test_dir/before.txt"
    local projects="$self_test_dir/projects"
    test_resumed_run
    make_fixture_project Main "$run_id"
    make_fixture_project Reserve "$run_id"
    make_fixture_project Unmarked
    make_fixture_project Other other-run
    cat >"$projects_file" <<EOF
# The self-test projects.
main|$projects/Main/Main.xcodeproj|Main|platform=macOS
reserve|$projects/Reserve/Reserve.xcodeproj|Reserve|platform=macOS|reserve
unmarked|$projects/Unmarked/Unmarked.xcodeproj|Unmarked|platform=macOS
other|$projects/Other/Other.xcodeproj|Other|platform=macOS
EOF
    check_projects_file
    check_build_fixture "$projects/Main/Main.xcodeproj"
    expect_stop "an unmarked build" "not a marked fixture project" check_build_fixture "$projects/Unmarked/Unmarked.xcodeproj"
    make_fixture_directory Main-aaaa "$projects/Main/Main.xcodeproj"
    make_fixture_directory Reserve-bbbb "$projects/Reserve/Reserve.xcodeproj"
    make_fixture_directory Unmarked-cccc "$projects/Unmarked/Unmarked.xcodeproj"
    make_fixture_directory Other-dddd "$projects/Other/Other.xcodeproj"
    make_fixture_directory Real-eeee "$self_test_dir/real/Real.xcodeproj"
    mkdir -p "$derived_data/NoPlist-ffff/Build"
    ln -s "$derived_data/Main-aaaa" "$derived_data/Link-gggg"
    mkdir -p "$derived_data/ModuleCache.noindex"
    printf 'stray\n' >"$derived_data/stray file.txt"

    # An exclusion of the user: the release keeps it.
    "$svalnir" config exclusions add "$self_test_dir/user-kept" --format json >/dev/null \
        || fail "self-test: the exclusion of the user was refused"
    listed_now "$before"

    protect_derived_data self-test-1
    printf '%s\n' "$derived_data/Unmarked-cccc" "$derived_data/Other-dddd" "$derived_data/Real-eeee" \
        "$derived_data/NoPlist-ffff" "$derived_data/Link-gggg" "$derived_data/ModuleCache.noindex" \
        "$derived_data/stray file.txt" >"$expected"
    expect_same "the excluded paths of the first protection" "$expected" "$out_dir/exclusions/self-test-1.txt"
    printf 'self-test: each excluded path:\n'
    sed 's/^/  /' "$out_dir/exclusions/self-test-1.txt"
    listed_now "$listed"
    cat "$before" "$expected" >"$self_test_dir/expected-listed.txt"
    expect_same "the exclusions in effect after the protection" "$self_test_dir/expected-listed.txt" "$listed"
    printf 'Main-aaaa\t%s\t%s\nReserve-bbbb\t%s\t%s\n' "$projects/Main/Main.xcodeproj" "$run_id" \
        "$projects/Reserve/Reserve.xcodeproj" "$run_id" >"$expected"
    expect_same "the fixture manifest" "$expected" "$(manifest)"
    expect_stop "a mixed DerivedData root" "automatic validation refuses" verify_automatic_root
    test_isolated_root

    # A second protection adds only the new entry.
    make_fixture_directory Later-hhhh "$self_test_dir/real/Later.xcodeproj"
    protect_derived_data self-test-2
    grep -Fxq -- "$derived_data/Later-hhhh" "$out_dir/exclusions/self-test-2.txt" \
        || fail "self-test: the second protection did not exclude the new entry"
    [ "$(cut -f2 "$(own_exclusions)" | grep -c .)" -eq 8 ] \
        || fail "self-test: the own exclusions are not the eight foreign entries"
    printf 'self-test: a new entry is excluded once: ok\n'

    # The reserve exclusion and its release.
    local reserve
    reserve="$(fixture_directory_of "$(reserve_project_path)")" || fail "self-test: no reserve directory"
    [ "$reserve" = "$derived_data/Reserve-bbbb" ] || fail "self-test: the reserve directory is $reserve"
    add_exclusion reserve "$reserve"
    printf '%s\n' "$reserve" >"$(reserve_file)"
    protect_derived_data self-test-reserve
    grep -Fxq -- "$reserve" "$out_dir/exclusions/self-test-reserve.txt" \
        || fail "self-test: the protection with the reserve does not list the reserve directory"
    release_reserve
    listed_now "$listed"
    ! grep -Fxq -- "$reserve" "$listed" || fail "self-test: the reserve exclusion is still in effect"
    grep -Fxq -- "$derived_data/Real-eeee" "$listed" || fail "self-test: the release of the reserve removed a foreign exclusion"
    printf 'self-test: the reserve exclusion and its release: ok\n'

    # A document of the script has each exclusion in effect.
    printf 'schema_version = 1\n' >"$self_test_dir/config.toml"
    append_exclusions "$self_test_dir/config.toml"
    "$svalnir" config validate --config "$self_test_dir/config.toml" --format json >/dev/null \
        || fail "self-test: the document with the exclusions is not valid"
    printf 'self-test: the configuration document has each exclusion and is valid: ok\n'

    # Stops: an unreadable root, a name that the configuration refuses, and
    # a plan target outside a fixture directory.
    chmod 000 "$derived_data"
    expect_stop "an unreadable root" "cannot read the DerivedData root" protect_derived_data self-test-unreadable
    chmod 700 "$derived_data"
    mkdir "$derived_data/Bad[1]-iiii"
    expect_stop "a name that the configuration refuses" "was refused (invalid_exclusion_path)" \
        protect_derived_data self-test-bad
    rmdir "$derived_data/Bad[1]-iiii"
    local file="$self_test_dir/plan.json" target outside
    target="$(test_target Main-aaaa/Build/Products "$BATCH_ITEMS" "$BATCH_BYTES")"
    outside="$(test_target Real-eeee/Build/Products 1 1)"
    test_plan "" 0 >"$file"
    check_plan_targets "$file"
    expect_stop "an empty automatic case" "automatic case not run" check_auto_batch
    test_plan "$target,$outside" 2 >"$file"
    expect_stop "a plan target outside a fixture directory" "is not in a fixture directory" check_plan_targets "$file"
    test_plan "$target,{},$outside" 3 >"$file"
    expect_stop "a missing target kind" "target 1 is not a file target" check_plan_targets "$file"
    test_plan "$target" 2 >"$file"
    expect_stop "a missing target" "invalid target count" check_plan_targets "$file"
    test_plan "$(test_target Main-aaaa/Logs 1 1)" 1 >"$file"
    expect_stop "an unreviewed directory" "is not a reviewed project unit" check_plan_targets "$file"
    test_plan "$(test_target Main-aaaa/Index.noindex 100001 1)" 1 >"$file"
    expect_stop "the executor entry limit" "exceeds the r4 unit limits" check_plan_targets "$file"
    test_plan "$(test_target Main-aaaa/Index.noindex 257 1),$(test_target Main-aaaa/Build/Products 1 1073741825)" 2 >"$file"
    check_plan_targets "$file"
    expect_stop "no unit fits a batch" "automatic case not run" check_auto_batch
    test_plan "$target" 1 >"$file"
    mode=orphan
    expect_stop "a project in an orphan run" "is not in a fixture directory" check_plan_targets "$file"
    mode=self_test
    check_plan_targets "$file"
    [ "$plan_target_count" -eq 1 ] || fail "self-test: a plan with one fixture target was not accepted"
    check_auto_batch
    write_auto_config "$self_test_dir/automatic.toml" 21474836480 -5
    "$svalnir" config validate --config "$self_test_dir/automatic.toml" --format json >/dev/null \
        || fail "self-test: the configuration with batch limits is not valid"
    printf 'self-test: a fixture at both batch limits: ok\n'
    expect_stop "a target path with '..'" "has the component '..'" \
        check_relative "Main-aaaa/../Real-eeee/Build"
    mkdir -p "$self_test_dir/elsewhere"
    ln -s "$self_test_dir/elsewhere" "$derived_data/Main-aaaa/Build/Linked"
    expect_stop "a target path through a symbolic link" "has the symbolic link" \
        check_relative "Main-aaaa/Build/Linked/Debug"
    rm "$derived_data/Main-aaaa/Build/Linked"

    # A fixture directory stays one after its project folder is gone (the
    # orphan layout), and an agent of another state directory does not
    # count.
    rm -r "$projects/Main"
    is_fixture_directory Main-aaaa || fail "self-test: the fixture directory of a removed project is not a fixture"
    if fixture_in_scope Main-aaaa; then fail "self-test: a missing project is in the regular run"; fi
    printf 'missing|%s/Main/Main.xcodeproj|Main|platform=macOS|orphan\n' "$projects" >"$self_test_dir/orphan.txt"
    local saved_projects="$projects_file"
    projects_file="$self_test_dir/orphan.txt"
    mode=orphan
    test_plan "$(test_target Main-aaaa 1 1)" 1 >"$file"
    check_plan_targets "$file"
    projects_file="$saved_projects"
    mode=self_test
    agent_running && fail "self-test: an agent was found for the temporary state directory"
    printf 'self-test: a fixture directory with no project folder stays a fixture: ok\n'

    # The release removes only the own exclusions.
    agent_pid=""
    release_own_exclusions
    listed_now "$listed"
    expect_same "the exclusions in effect after the release" "$before" "$listed"
    [ ! -s "$(own_exclusions)" ] || fail "self-test: own exclusions are left after the release"
    printf 'self-test: each released path:\n'
    sed 's/^/  /' "$out_dir"/exclusions/released-*.txt
    printf 'self-test: passed\n'
}

# --- Main -------------------------------------------------------------------

agent_pid=""
guard_enabled=0

# At the end and at an early end (a failed step, Control-C), the script
# disables the disk guard that it enabled, stops the agent that it started,
# waits for its background build, and then removes its own exclusions, so
# that no automatic removal continues unattended and no exclusion of the
# script stays.
on_exit() {
    local status=$?
    # The guard can be on from this run or from an earlier run of steps 20
    # to 23 in the same state directory.
    if [ "$guard_enabled" -eq 1 ] || { [ "$mode" = steps ] && [ "$last_step" -ge 20 ]; }; then
        [ ! -x "$svalnir" ] || "$svalnir" policy disable disk-guard >/dev/null 2>&1 </dev/null || true
    fi
    if [ -n "$agent_pid" ] && kill -0 "$agent_pid" 2>/dev/null; then
        kill -INT "$agent_pid" 2>/dev/null || true
        wait "$agent_pid" 2>/dev/null || true
    fi
    if [ -n "$long_build_pid" ] && kill -0 "$long_build_pid" 2>/dev/null; then
        wait "$long_build_pid" 2>/dev/null || true
    fi
    release_own_exclusions || true
    exit "$status"
}

verify_resumed_run() {
    printf '%s\n' "$run_id" | cmp -s "$out_dir/step02-run-id.txt" - \
        || fail "the run marker does not match step 2; stop"
    shasum -a 256 "$svalnir" "$svalnir_agent" | cmp -s "$out_dir/step03-shasum.txt" - \
        || fail "the executables do not match step 3; stop"
    printf '%s\n' "$SVALNIR_STATE_DIR" | cmp -s "$out_dir/step04-state-dir.txt" - \
        || fail "the state directory does not match step 4; stop"
}

configure_run() {
    [ -n "$projects_file" ] || fail "--projects FILE is necessary"
    [ -f "$projects_file" ] || fail "the projects file does not exist: $projects_file"
    case "$first_step$last_step" in
        *[!0-9]*) fail "--steps must be FIRST-LAST with numbers from 2 to 24" ;;
    esac
    [ "$first_step" -ge 2 ] && [ "$last_step" -le 24 ] && [ "$first_step" -le "$last_step" ] \
        || fail "--steps must be FIRST-LAST with numbers from 2 to 24"
    # Steps 20 to 24 enable the guard, start the agent, and stop it, so they
    # run in one run of the script.
    if [ "$last_step" -ge 20 ] && [ "$last_step" -lt 24 ] || { [ "$first_step" -gt 20 ] && [ "$first_step" -le 24 ]; }; then
        fail "steps 20 to 24 run in one run of the script: use --steps 20-24 (or a range that ends before step 20)"
    fi
    derived_data="$HOME/Library/Developer/Xcode/DerivedData"
    run_marker="$HOME/.svalnir-xcode-promotion-run"
    export SVALNIR_STATE_DIR="${SVALNIR_STATE_DIR:-$HOME/svalnir-validation-state}"
    # One spelling of the state directory, so that the command line of an
    # agent of an earlier run matches it.
    while [ "${#SVALNIR_STATE_DIR}" -gt 1 ] && [ "${SVALNIR_STATE_DIR%/}" != "$SVALNIR_STATE_DIR" ]; do
        SVALNIR_STATE_DIR="${SVALNIR_STATE_DIR%/}"
    done
    if [ -d "$SVALNIR_STATE_DIR" ]; then
        SVALNIR_STATE_DIR="$(cd "$SVALNIR_STATE_DIR" && pwd -P)"
    fi
    check_account
    check_projects_file
    mkdir -p "$out_dir"
    out_dir="$(cd "$out_dir" && pwd -P)"
    mkdir -p "$out_dir/exclusions"
    if [ "$mode" = orphan ] || { [ "$first_step" -gt 4 ] && [ "$last_step" -ge 9 ]; }; then
        verify_resumed_run
    fi
    if [ "$mode" = steps ] && [ "$first_step" -eq 20 ]; then
        verify_automatic_root
    fi
    # The root must be readable before the first step.
    root_entries >/dev/null
    ! agent_running \
        || fail "an agent runs with the state directory $SVALNIR_STATE_DIR; stop it before a run of the script"
}

if [ "$mode" = self_test ]; then
    self_test
    exit 0
fi

configure_run
trap on_exit EXIT

if [ "$mode" = orphan ]; then
    [ -x "$svalnir" ] || fail "no svalnir in $bin_dir; build it in step 3"
    printf '%s start of the orphan steps, output %s\n' "$(utc)" "$out_dir" | tee -a "$out_dir/manual-steps.txt"
    run_orphan
    printf '\n%s end of the orphan steps\n' "$(utc)" | tee -a "$out_dir/manual-steps.txt"
    exit 0
fi

[ -x "$svalnir" ] && [ -x "$svalnir_agent" ] || [ "$first_step" -le 3 ] \
    || fail "no svalnir and svalnir-agent in $bin_dir; build them in step 3"
printf '%s start of steps %s to %s, output %s\n' "$(utc)" "$first_step" "$last_step" "$out_dir" \
    | tee -a "$out_dir/manual-steps.txt"

step="$first_step"
while [ "$step" -le "$last_step" ]; do
    printf '\n== Step %s ==\n' "$step"
    if [ "$step" -ge 9 ]; then
        protect_derived_data "step$(printf '%02d' "$step")-start"
    else
        classify_root
    fi
    "step$step"
    step=$((step + 1))
done
printf '\n%s end of steps %s to %s\n' "$(utc)" "$first_step" "$last_step" | tee -a "$out_dir/manual-steps.txt"
