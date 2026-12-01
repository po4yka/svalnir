#!/usr/bin/env bash
# Run the host procedure of xcode.inactive-derived-data in a dedicated user
# account: docs/VALIDATION.md section 13, "Host procedure for
# `xcode.inactive-derived-data`", and the owner checklist of
# docs/validation/README.md.
#
# Usage:
#   scripts/xcode-promotion-run.sh --projects FILE [--out DIR] [--bin DIR]
#       [--steps FIRST-LAST] [--no-wait]
#
# Only the project owner runs this script, in a standard user account that
# the owner made for the run (step 1). The script removes the DerivedData of
# that account. It refuses to start when:
#   - the user is the superuser or a member of the group admin;
#   - the file ~/.svalnir-xcode-validation-account does not exist (the owner
#     makes it in the new account, as the sign that this is that account);
#   - Xcode has a custom DerivedData location;
#   - the DerivedData root has an entry that is not in the manifest of the
#     script (derived-data-manifest.txt in the output directory). The script
#     adds an entry to the manifest only when it appears after a build of a
#     listed project, or after a manual step with a listed project, and its
#     info.plist names a listed project. A name that ends with ".noindex" is
#     a shared cache of Xcode and is also accepted then.
# The script checks the DerivedData root again before each step.
#
# The script runs each step that a script can run, prints each manual step
# and waits for Enter (or continues with --no-wait), and writes the outputs
# that the promotion record needs into one directory. For each command it
# writes a command record: NAME.cmd (the command, the start and end time in
# UTC, and the exit status), the standard output in NAME.EXT, and the
# standard error in NAME.err.
#
# The projects file has one line for each disposable project, with four
# fields separated by "|", and "#" for a comment:
#   NAME|PROJECT_PATH.xcodeproj|SCHEME|DESTINATION
# for example:
#   macapp|/Users/val/Validation/MacApp/MacApp.xcodeproj|MacApp|platform=macOS
#   iosapp|/Users/val/Validation/IOSApp/IOSApp.xcodeproj|IOSApp|platform=iOS Simulator,name=iPhone 17
# The first project is the "long" project of steps 9, 17, and 23: its clean
# build must take more than one minute.
#
# The steps are 2 to 24. Step 1 (make the account) is manual and comes
# first. Step 12 (the age) is a wait of 14 days: the script stops after
# step 12, and the next run starts with --steps 13-24. Step 19 makes new
# units, so the script also stops after step 19 for a second wait of 14
# days before --steps 20-24 (host run 5, D-22). The rule takes the
# age of a unit from the newest modification time and status change time
# (ctime) of its content, and touch sets the ctime to now, so the touch
# method of step 12 cannot make a unit old enough (host run 5, D-19). Run one Xcode version at a time: set DEVELOPER_DIR, and run steps 6
# to 8 again for each further Xcode version with --steps 6-8 and a new
# output directory.

set -euo pipefail

readonly RULE="xcode.inactive-derived-data"
readonly MARKER_NAME=".svalnir-xcode-validation-account"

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
        --no-wait) wait_for_user=0; shift ;;
        -h | --help) usage ;;
        *) fail "unknown argument: $1" ;;
    esac
done

[ -n "$projects_file" ] || fail "--projects FILE is necessary"
[ -f "$projects_file" ] || fail "the projects file does not exist: $projects_file"
case "$first_step$last_step" in
    *[!0-9]*) fail "--steps must be FIRST-LAST with numbers from 2 to 24" ;;
esac
[ "$first_step" -ge 2 ] && [ "$last_step" -le 24 ] && [ "$first_step" -le "$last_step" ] \
    || fail "--steps must be FIRST-LAST with numbers from 2 to 24"

readonly derived_data="$HOME/Library/Developer/Xcode/DerivedData"
readonly svalnir="$bin_dir/svalnir"
readonly svalnir_agent="$bin_dir/svalnir-agent"
export SVALNIR_STATE_DIR="${SVALNIR_STATE_DIR:-$HOME/svalnir-validation-state}"

# --- Guards -----------------------------------------------------------------

check_account() {
    [ "$(id -u)" -ne 0 ] || fail "the superuser cannot run this script"
    if dseditgroup -o checkmember -m "$(id -un)" admin >/dev/null 2>&1 \
        || id -Gn | tr ' ' '\n' | grep -Fxq admin; then
        fail "the user $(id -un) is in the group admin; use the standard user account of step 1"
    fi
    [ -f "$HOME/$MARKER_NAME" ] \
        || fail "$HOME/$MARKER_NAME does not exist; make it only in the dedicated account of step 1"
    if defaults read com.apple.dt.Xcode IDECustomDerivedDataLocation >/dev/null 2>&1; then
        fail "Xcode has a custom DerivedData location; step 5 needs the default location"
    fi
    case "$SVALNIR_STATE_DIR" in
        /*) ;;
        *) fail "SVALNIR_STATE_DIR must be an absolute path" ;;
    esac
}

manifest() {
    printf '%s/derived-data-manifest.txt' "$out_dir"
}

# Prints each entry of the DerivedData root, one name on each line.
root_entries() {
    [ -d "$derived_data" ] || return 0
    find "$derived_data" -mindepth 1 -maxdepth 1 -exec basename {} \; | LC_ALL=C sort
}

# Stops the script when the DerivedData root has an entry that is not in
# the manifest.
check_derived_data() {
    local entry
    [ -f "$(manifest)" ] || : >"$(manifest)"
    while IFS= read -r entry; do
        [ -n "$entry" ] || continue
        if ! grep -Fxq -- "$entry" "$(manifest)"; then
            fail "the DerivedData root has the entry '$entry', which this script did not make; stop"
        fi
    done < <(root_entries)
}

# Prints 0 when the info.plist of the project directory NAME names the
# directory of a listed project.
names_listed_project() {
    local plist="$derived_data/$1/info.plist" workspace name path
    [ -f "$plist" ] || return 1
    workspace="$(plutil -extract WorkspacePath raw -o - "$plist" 2>/dev/null)" || return 1
    while IFS='|' read -r name path _; do
        case "$name" in '' | '#'*) continue ;; esac
        [ "$workspace" = "$path" ] && return 0
    done < <(project_lines)
    return 1
}

# Adds the entries that are new since the list BEFORE (a file) to the
# manifest, when each one belongs to a listed project. Else it stops.
accept_new_entries() {
    local before="$1" entry
    while IFS= read -r entry; do
        [ -n "$entry" ] || continue
        grep -Fxq -- "$entry" "$before" && continue
        grep -Fxq -- "$entry" "$(manifest)" && continue
        case "$entry" in
            *.noindex) ;;
            *) names_listed_project "$entry" \
                   || fail "the new DerivedData entry '$entry' names no listed project; stop" ;;
        esac
        printf '%s\n' "$entry" >>"$(manifest)"
    done < <(root_entries)
}

# --- Records ----------------------------------------------------------------

utc() {
    date -u +%Y-%m-%dT%H:%M:%SZ
}

# record NAME EXT COMMAND...: runs the command and writes NAME.cmd,
# NAME.EXT, and NAME.err in the output directory. Returns the exit status
# of the command.
record() {
    local name="$1" extension="$2" status
    shift 2
    {
        printf '$'
        printf ' %q' "$@"
        printf '\n# started at %s\n' "$(utc)"
    } >"$out_dir/$name.cmd"
    set +e
    "$@" >"$out_dir/$name.$extension" 2>"$out_dir/$name.err"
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

plan() {
    record "$1" json "$svalnir" clean plan --mode evict --rule "$RULE" --format json || true
    printf '    plan_id %s, targets %s, discovery.complete %s\n' \
        "$(json_value "$out_dir/$1.json" result.explanation.plan.plan_id)" \
        "$(json_value "$out_dir/$1.json" result.explanation.targets)" \
        "$(json_value "$out_dir/$1.json" result.discovery.complete)"
}

# --- Projects ---------------------------------------------------------------

project_lines() {
    grep -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$projects_file"
}

first_project_line() {
    project_lines | head -n 1
}

# build NAME_PREFIX LINE ACTION...: one xcodebuild of a listed project.
build_project() {
    local prefix="$1" line="$2" name path scheme destination before
    shift 2
    IFS='|' read -r name path scheme destination <<<"$line"
    before="$(mktemp "$out_dir/entries.XXXXXX")"
    root_entries >"$before"
    record "$prefix-$name" txt /usr/bin/time -p xcodebuild -project "$path" -scheme "$scheme" \
        -destination "$destination" "$@" </dev/null || true
    accept_new_entries "$before"
    rm -f "$before"
}

each_project() {
    local prefix="$1" line
    shift
    while IFS= read -r line; do
        build_project "$prefix" "$line" "$@"
    done < <(project_lines)
}

# The project directories of the DerivedData root that the manifest has.
project_directories() {
    local entry
    while IFS= read -r entry; do
        case "$entry" in *.noindex | '') continue ;; esac
        [ -d "$derived_data/$entry" ] && printf '%s\n' "$derived_data/$entry"
    done <"$(manifest)"
}

# Starts a clean build of the first project in the background and waits
# until its build database exists. Sets long_build_pid.
long_build_pid=""
start_long_build() {
    local prefix="$1" name path scheme destination waited=0
    IFS='|' read -r name path scheme destination <<<"$(first_project_line)"
    manual "Step ${prefix#step}: change one source file of the project $name, so that its next build takes more than one minute. Do not clean the project: a clean removes its units."
    printf '$ xcodebuild -project %q -scheme %q -destination %q build\n# started at %s\n' \
        "$path" "$scheme" "$destination" "$(utc)" >"$out_dir/$prefix-build.cmd"
    xcodebuild -project "$path" -scheme "$scheme" -destination "$destination" build \
        </dev/null >"$out_dir/$prefix-build.txt" 2>"$out_dir/$prefix-build.err" &
    long_build_pid=$!
    while [ "$waited" -lt 120 ]; do
        if find "$derived_data" -path '*/XCBuildData/build.db' -newer "$out_dir/$prefix-build.cmd" \
            2>/dev/null | grep -q .; then
            break
        fi
        sleep 1
        waited=$((waited + 1))
    done
    if [ "$waited" -ge 120 ]; then
        note "Step ${prefix#step}: no build database changed in 120 s; the build may not be in progress. Write that in the record."
    fi
}

finish_long_build() {
    local prefix="$1" pid="$2" status=0
    wait "$pid" || status=$?
    printf '# ended at %s\n# exit status: %s\n' "$(utc)" "$status" >>"$out_dir/$prefix-build.cmd"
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
}

step3() {
    manual "Step 3: on a branch, set the lifecycle state of the layout derived-data-project-v1 in crates/svalnir-agent/src/rules/xcode.rs to automatic_eviction_validated, with the record_id of the record as its reference. Commit it on that branch. Do not merge it."
    record step03-lifecycle txt grep -n 'AutomaticEvictionValidated' "$repo_root/crates/svalnir-agent/src/rules/xcode.rs" || true
    record step03-revision txt git -C "$repo_root" rev-parse HEAD || true
    (cd "$repo_root" && record step03-check txt scripts/check.sh) || true
    (cd "$repo_root" && record step03-build txt cargo build --release --locked --workspace --bins) || true
    record step03-shasum txt shasum -a 256 "$svalnir" "$svalnir_agent" || true
}

step4() {
    note "Step 4: SVALNIR_STATE_DIR=$SVALNIR_STATE_DIR for each command of the script."
    record step04-state-dir txt printf '%s\n' "$SVALNIR_STATE_DIR"
}

step5() {
    local before
    before="$(mktemp "$out_dir/entries.XXXXXX")"
    root_entries >"$before"
    manual "Step 5: make the disposable Xcode projects of the projects file outside the DerivedData root: an application for macOS and one for an iOS simulator, each with a unit test target and a Swift package dependency. Do not set a custom DerivedData location."
    local name path
    : >"$out_dir/step05-fixture-manifest.txt"
    while IFS='|' read -r name path _; do
        [ -d "$path" ] || fail "the project $name does not exist: $path"
        printf '%s %s\n' "$name" "$path" >>"$out_dir/step05-fixture-manifest.txt"
        find "$(dirname "$path")" -maxdepth 2 -print >>"$out_dir/step05-fixture-manifest.txt"
    done < <(project_lines)
    accept_new_entries "$before"
    rm -f "$before"
}

step6() {
    each_project step06-debug -configuration Debug build
    each_project step06-release -configuration Release build
    each_project step06-test test
    local before
    before="$(mktemp "$out_dir/entries.XXXXXX")"
    root_entries >"$before"
    manual "Step 6: open each project in Xcode and wait until the indexing ends. Then quit Xcode."
    accept_new_entries "$before"
    rm -f "$before"
}

step7() {
    record step07-find txt find "$derived_data" -mindepth 2 -maxdepth 4 -print || true
    note "Step 7: compare each child of Build/Products, Build/Intermediates.noindex, and Index.noindex in step07-find.txt with the allow-list of docs/CLEANUP_RULES.md section 11. Write each difference in allow_list_observations."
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
    record step09-build-database txt find "$derived_data" -path '*/XCBuildData/*' -name 'build.db*' -print || true
    finish_long_build step09 "$pid"
    accept_new_entries /dev/null
    note "Step 9: examine whether the lock query finds a lock when no producer process is in the inventory. If it cannot be examined, write the limit in the record."
}

step10() {
    manual "Step 10: open one project in Xcode and leave Xcode idle on it."
    plan step10-plan
    manual "Step 10: quit Xcode."
}

step11() {
    each_project step11-build -configuration Debug build
    plan step11-plan
}

step12() {
    record step12-ages txt find "$derived_data" -mindepth 1 -maxdepth 3 -exec stat -f '%Sm %Sc %N' {} \; || true
    if [ "$last_step" -gt 12 ]; then
        note "Step 12: wait 14 days with no build and no Xcode, then run the script again with --steps 13-24. The script stops here."
        exit 0
    fi
}

write_base_config() {
    printf 'schema_version = 1\n' >"$out_dir/config.toml"
}

step13() {
    write_base_config
    record step13-validate json "$svalnir" config validate --config "$out_dir/config.toml" --format json || true
    rm -f "$out_dir/revision.txt"
    apply_config step13-apply "$out_dir/config.toml"
}

step14() {
    plan step14-plan
}

step15() {
    local directory unit
    IFS= read -r directory < <(project_directories) || fail "step 15: no project directory"
    unit="$directory/Build/Products/Debug"
    [ -d "$unit" ] && [ ! -L "$unit" ] || fail "step 15: $unit is not a directory"
    mkdir -p "$unit/Fixture.app.dSYM" "$unit/Fixture.xcarchive"
    printf 'fixture\n' >"$unit/fixture.mobileprovision"
    ln -s /usr/bin/true "$unit/fixture-link"
    printf 'fixture\n' >"$unit/fixture-hard-link-source"
    ln "$unit/fixture-hard-link-source" "$unit/fixture-hard-link"
    note "Step 15: exclusion fixtures below the accepted child $unit of the unit Build/Products: a .dSYM directory, an .xcarchive directory, a .mobileprovision file, a symbolic link, and a hard-linked file. The new entries also make the unit younger than 14 days; write each reason that the plan gives for the unit."
    record step15-fixtures txt find "$unit" -maxdepth 1 -print || true
    plan step15-plan
}

step16() {
    local plan_id target moved
    plan step16-plan
    plan_id="$(json_value "$out_dir/step16-plan.json" result.explanation.plan.plan_id)"
    target="$(json_value "$out_dir/step16-plan.json" result.explanation.targets.0.path.value)"
    [ "$plan_id" != absent ] && [ "$target" != absent ] || fail "step 16: the plan has no target"
    case "$target" in
        "$derived_data"/?*/?*) ;;
        *) fail "step 16: the target $target is not below $derived_data" ;;
    esac
    [ -d "$target" ] && [ ! -L "$target" ] || fail "step 16: the target $target is not a directory"
    moved="$HOME/svalnir-validation-moved-unit"
    [ ! -e "$moved" ] || fail "step 16: $moved exists"
    mv "$target" "$moved"
    mkdir "$target"
    printf 'replacement\n' >"$target/replacement.txt"
    note "Step 16: the target $target was moved to $moved, and a directory with one file was made at its name."
    record_interactive step16-apply json "$svalnir" clean apply --plan "$plan_id" --format json || true
    record step16-find txt find "$target" "$moved" -maxdepth 1 -print || true
}

step17() {
    local plan_id pid
    plan step17-plan
    plan_id="$(json_value "$out_dir/step17-plan.json" result.explanation.plan.plan_id)"
    if [ "$plan_id" = absent ]; then
        note "Step 17: no plan: step 16 removed each eligible unit, so no aged unit is left (D-22). Step 17 did not run; write that in the record."
        return 0
    fi
    start_long_build step17
    pid="$long_build_pid"
    record_interactive step17-apply json "$svalnir" clean apply --plan "$plan_id" --format json || true
    finish_long_build step17 "$pid"
    accept_new_entries /dev/null
}

step18() {
    local plan_id
    plan step18-plan
    plan_id="$(json_value "$out_dir/step18-plan.json" result.explanation.plan.plan_id)"
    if [ "$plan_id" = absent ]; then
        note "Step 18: no plan: no aged unit is left (D-22). Step 18 did not run; write that in the record."
        record step18-history json "$svalnir" history --format json || true
        return 0
    fi
    record_interactive step18-apply json "$svalnir" clean apply --plan "$plan_id" --format json || true
    record step18-history json "$svalnir" history --format json || true
    record step18-find txt find "$derived_data" -mindepth 1 -maxdepth 3 -print || true
}

step19() {
    each_project step19-debug -configuration Debug build
    each_project step19-test test
    local before
    before="$(mktemp "$out_dir/entries.XXXXXX")"
    root_entries >"$before"
    manual "Step 19: open each project in Xcode, write the time until the indexing ends, then quit Xcode. The times of the builds are in step19-*.err (time -p writes them to the standard error)."
    accept_new_entries "$before"
    rm -f "$before"
    if [ "$last_step" -gt 19 ]; then
        note "Step 19 made new units. Wait 14 days with no build and no Xcode, then run the script again with --steps 20-24 (D-22). The script stops here."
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
emergency_below = "1GiB"
reclaim_below = "${reclaim}GiB"
warn_below = "${warn}GiB"
recover_above = "${recover}GiB"

[memory_guard]
enabled = false
EOF
}

# The revision in effect: the revision of the last config apply of the
# script (revision.txt in the output directory).
current_revision() {
    if [ -f "$out_dir/revision.txt" ]; then cat "$out_dir/revision.txt"; else printf 'none\n'; fi
}

# apply_config NAME FILE: config apply with the revision in effect as the
# expected revision; keeps the new revision in revision.txt.
apply_config() {
    local revision
    record "$1" json "$svalnir" config apply --config "$2" \
        --expected-revision "$(current_revision)" --format json || true
    revision="$(json_value "$out_dir/$1.json" result.report.revision.revision_id)"
    [ "$revision" != absent ] || fail "$1: config apply gave no revision; read $1.json and $1.err"
    printf '%s\n' "$revision" >"$out_dir/revision.txt"
}

enable_disk_guard() {
    record "$1" json "$svalnir" policy enable disk-guard --accept-permanent-eviction \
        --expected-revision "$(current_revision)" --format json \
        || fail "$1: policy enable failed; read $1.json and $1.err"
    guard_enabled=1
}

step20() {
    local available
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
    printf '$ %q --foreground --state-dir %q\n# started at %s\n' "$svalnir_agent" "$SVALNIR_STATE_DIR" "$(utc)" \
        >"$out_dir/step21-agent.cmd"
    "$svalnir_agent" --foreground --state-dir "$SVALNIR_STATE_DIR" 2>"$out_dir/step21-agent.err" &
    agent_pid=$!
    printf '%s\n' "$agent_pid" >"$(agent_pid_file)"
    sleep 2
    kill -0 "$agent_pid" 2>/dev/null || fail "step 21: the agent stopped at once; read step21-agent.err"
    note "Step 21: the agent runs with PID $(cat "$(agent_pid_file)"), with no service. Waiting 150 s for two sample intervals and the discovery."
    sleep 150
    record step21-agent-status json "$svalnir" agent status --format json || true
    record step21-history json "$svalnir" history --format json || true
}

step22() {
    local available
    record step22-status json "$svalnir" status --format json || true
    available="$(available_bytes "$out_dir/step22-status.json")"
    write_auto_config "$out_dir/config-step22.toml" "$available" 5
    apply_config step22-apply "$out_dir/config-step22.toml"
    enable_disk_guard step22-enable
    note "Step 22: waiting 180 s for sustain_for and the first batch."
    sleep 180
    record step22-agent-status json "$svalnir" agent status --format json || true
    record step22-history json "$svalnir" history --format json || true
    record step22-find txt find "$derived_data" -mindepth 1 -maxdepth 3 -print || true
}

step23() {
    local pid available
    note "Step 23: the units that step 22 did not remove are the candidates of this step. When step 22 removed each unit, no unit is eligible, and this step does not show the producer check; write that in the record."
    record step23-disable json "$svalnir" policy disable disk-guard --format json || true
    record step23-status json "$svalnir" status --format json || true
    available="$(available_bytes "$out_dir/step23-status.json")"
    write_auto_config "$out_dir/config-step23-advisory.toml" "$available" -5
    apply_config step23-apply-advisory "$out_dir/config-step23-advisory.toml"
    enable_disk_guard step23-enable-advisory
    note "Step 23: waiting 150 s so that the discovery of the advisory band runs again."
    sleep 150
    start_long_build step23
    pid="$long_build_pid"
    write_auto_config "$out_dir/config-step23.toml" "$available" 5
    apply_config step23-apply "$out_dir/config-step23.toml"
    enable_disk_guard step23-enable
    sleep 60
    record step23-agent-status json "$svalnir" agent status --format json || true
    record step23-history json "$svalnir" history --format json || true
    finish_long_build step23 "$pid"
    accept_new_entries /dev/null
    record step23-find txt find "$derived_data" -mindepth 1 -maxdepth 3 -print || true
}

step24() {
    local pid status=0
    [ -n "$agent_pid" ] || fail "step 24: this run of the script did not start the agent (step 21); stop that agent with Control-C"
    pid="$agent_pid"
    [ "$(ps -p "$pid" -o comm= 2>/dev/null | xargs basename 2>/dev/null)" = svalnir-agent ] \
        || fail "step 24: the process $pid is not the agent of step 21"
    kill -INT "$pid" || fail "step 24: SIGINT to $pid failed"
    wait "$pid" 2>/dev/null || status=$?
    agent_pid=""
    printf '# ended at %s\n# exit status: %s\n' "$(utc)" "$status" >>"$out_dir/step21-agent.cmd"
    note "Step 24: the agent exited with status $status after SIGINT (the status is known only when this run of the script started the agent)."
    record step24-agent-status json "$svalnir" agent status --format json || true
    note "Step 24: after the record is complete, log out, and remove this account and its home directory as an administrator."
}

orphan_note() {
    note "The orphan layout derived-data-orphan-v1 has its own record and steps (section 13, \"Orphan layout\"): they need a source folder in the Trash and an external disk, so they are manual. Run them after step 19 and before step 20."
}

# --- Main -------------------------------------------------------------------

agent_pid=""
guard_enabled=0

# At an early end (a failed step, Control-C), the script disables the disk
# guard that it enabled, stops the agent that it started, and waits for its
# background build, so that no automatic removal continues unattended.
on_exit() {
    local status=$?
    if [ "$guard_enabled" -eq 1 ] && [ -n "$agent_pid" ]; then
        "$svalnir" policy disable disk-guard >/dev/null 2>&1 || true
    fi
    if [ -n "$agent_pid" ] && kill -0 "$agent_pid" 2>/dev/null; then
        kill -INT "$agent_pid" 2>/dev/null || true
        wait "$agent_pid" 2>/dev/null || true
    fi
    if [ -n "$long_build_pid" ] && kill -0 "$long_build_pid" 2>/dev/null; then
        wait "$long_build_pid" 2>/dev/null || true
    fi
    exit "$status"
}
trap on_exit EXIT

check_account
mkdir -p "$out_dir"
out_dir="$(cd "$out_dir" && pwd -P)"
check_derived_data
[ -x "$svalnir" ] && [ -x "$svalnir_agent" ] || [ "$first_step" -le 3 ] \
    || fail "no svalnir and svalnir-agent in $bin_dir; build them in step 3"
printf '%s start of steps %s to %s, output %s\n' "$(utc)" "$first_step" "$last_step" "$out_dir" \
    | tee -a "$out_dir/manual-steps.txt"

step="$first_step"
while [ "$step" -le "$last_step" ]; do
    check_derived_data
    printf '\n== Step %s ==\n' "$step"
    "step$step"
    [ "$step" -eq 19 ] && orphan_note
    step=$((step + 1))
done
check_derived_data
printf '\n%s end of steps %s to %s\n' "$(utc)" "$first_step" "$last_step" | tee -a "$out_dir/manual-steps.txt"
