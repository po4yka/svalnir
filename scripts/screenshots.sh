#!/usr/bin/env bash
# Render each screen of the GPUI client for each named fixture, in the light
# and the dark theme, each with and without Reduce Motion, to PNG files.
#
# Usage: scripts/screenshots.sh [--fixtures LIST] [--screens LIST]
#                               [--variants LIST] [--settle SECONDS]
#                               [--out DIRECTORY] [--no-build]
#
#   --fixtures LIST   Comma-separated fixture names (default: each fixture:
#                     healthy,pressure,unavailable,stale,agent-absent,drift)
#   --screens LIST    Comma-separated screen names (default: the seven
#                     screens: overview,storage,memory,applications,
#                     automation,history,diagnostics)
#   --variants LIST   Comma-separated variants (default: each variant:
#                     dark,light,dark-reduce-motion,light-reduce-motion)
#   --settle SECONDS  Wait after the window opens, before the capture
#                     (default: 4), so the first reads and the entry motion end
#   --out DIRECTORY   The run directory (default: target/screenshots/RUN_ID,
#                     which Git ignores)
#   --client-args ARGS
#                     More arguments for the client, separated by spaces, for
#                     example "--about" or "--focus dial"
#   --suffix TEXT     Add -TEXT to each file name, for a run with
#                     --client-args
#   --no-build        Use the built client; do not run cargo build
#
# The script builds `svalnir-gui` (debug), starts it once for each image
# with `--no-status-item --fixture NAME --appearance MODE [--reduce-motion]
# --screen NAME --size 1500x1080`, finds its window with CoreGraphics through
# JavaScript for Automation, captures the window with `screencapture -l`,
# and stops the client. Each image is FIXTURE/SCREEN-VARIANT.png in the run
# directory. The fixtures write nothing and read no host data.
#
# The pinned GPUI has an offscreen renderer for tests
# (`VisualTestAppContext::capture_screenshot`, feature `test-support`), but
# the main window of the client is built in `app::run` with the real
# application run loop, so this script captures the real window instead.
#
# It needs macOS, a logged-in graphical session, and the Screen Recording
# permission for the terminal that runs it. The images are a review aid:
# they are not evidence for a validation family (docs/VALIDATION.md).

set -euo pipefail

cd "$(dirname "$0")/.."

fixtures="healthy,pressure,unavailable,stale,agent-absent,drift"
screens="overview,storage,memory,applications,automation,history,diagnostics"
variants="dark,light,dark-reduce-motion,light-reduce-motion"
settle=4
out=""
build=1
client_args=""
suffix=""

usage() {
    sed -n '2,/^$/s/^# \{0,1\}//p' "$0" >&2
    exit 2
}

while [ "$#" -gt 0 ]; do
    case "$1" in
    --fixtures) fixtures="${2:?}"; shift 2 ;;
    --screens) screens="${2:?}"; shift 2 ;;
    --variants) variants="${2:?}"; shift 2 ;;
    --settle) settle="${2:?}"; shift 2 ;;
    --out) out="${2:?}"; shift 2 ;;
    --no-build) build=0; shift ;;
    --client-args) client_args="${2:?}"; shift 2 ;;
    --suffix) suffix="-${2:?}"; shift 2 ;;
    -h | --help) usage ;;
    *) echo "error: unknown option '$1'" >&2; usage ;;
    esac
done

if [ "$(uname -s)" != "Darwin" ]; then
    echo "error: the script needs macOS" >&2
    exit 1
fi
case "$settle" in
'' | *[!0-9]*) echo "error: --settle needs whole seconds" >&2; exit 2 ;;
esac

if [ "$build" -eq 1 ]; then
    cargo build -p svalnir-gui --locked >&2
fi
target_dir="$(cargo metadata --no-deps --format-version 1 --locked |
    sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')"
client="$target_dir/debug/svalnir-gui"
if [ ! -x "$client" ]; then
    echo "error: $client does not exist; run without --no-build" >&2
    exit 1
fi

if [ -z "$out" ]; then
    out="target/screenshots/$(date -u +%Y%m%dT%H%M%SZ)"
fi
mkdir -p "$out"

# Print the CoreGraphics number of the first normal window of process $1, or
# nothing while it has none.
window_of() {
    osascript -l JavaScript - "$1" <<'EOF' 2>/dev/null || true
ObjC.import('CoreGraphics');
function run(argv) {
    const pid = Number(argv[0]);
    const list = ObjC.deepUnwrap(ObjC.castRefToObject(
        $.CGWindowListCopyWindowInfo($.kCGWindowListOptionOnScreenOnly, $.kCGNullWindowID)));
    for (const window of list || []) {
        if (window.kCGWindowOwnerPID === pid && window.kCGWindowLayer === 0) {
            return String(window.kCGWindowNumber);
        }
    }
    return '';
}
EOF
}

pid=""
stop_client() {
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    fi
    pid=""
}
trap stop_client EXIT

count=0
failed=0
IFS=',' read -r -a fixture_list <<<"$fixtures"
IFS=',' read -r -a screen_list <<<"$screens"
IFS=',' read -r -a variant_list <<<"$variants"
extra_args=()
if [ -n "$client_args" ]; then
    IFS=' ' read -r -a extra_args <<<"$client_args"
fi
for fixture in "${fixture_list[@]}"; do
    mkdir -p "$out/$fixture"
    for screen in "${screen_list[@]}"; do
        for variant in "${variant_list[@]}"; do
            args=(--no-status-item --fixture "$fixture" --screen "$screen" --size 1500x1080)
            case "$variant" in
            dark) args+=(--appearance dark) ;;
            light) args+=(--appearance light) ;;
            dark-reduce-motion) args+=(--appearance dark --reduce-motion) ;;
            light-reduce-motion) args+=(--appearance light --reduce-motion) ;;
            *) echo "error: unknown variant '$variant'" >&2; exit 2 ;;
            esac
            if [ "${#extra_args[@]}" -gt 0 ]; then
                args+=("${extra_args[@]}")
            fi
            file="$out/$fixture/$screen-$variant$suffix.png"
            "$client" "${args[@]}" >/dev/null 2>&1 &
            pid=$!
            window=""
            for _ in $(seq 1 100); do
                window="$(window_of "$pid")"
                [ -n "$window" ] && break
                sleep 0.2
            done
            if [ -z "$window" ]; then
                echo "error: no window for $fixture $screen $variant" >&2
                failed=$((failed + 1))
                stop_client
                continue
            fi
            sleep "$settle"
            # The window can be replaced while the first reads load, so
            # look it up again before each try.
            captured=0
            for _ in 1 2 3; do
                window="$(window_of "$pid")"
                if [ -n "$window" ] && screencapture -x -o -l "$window" "$file" 2>/dev/null; then
                    captured=1
                    break
                fi
                sleep 1
            done
            if [ "$captured" -eq 1 ]; then
                count=$((count + 1))
                echo "$file"
            else
                echo "error: the capture of $fixture $screen $variant failed" >&2
                failed=$((failed + 1))
            fi
            stop_client
        done
    done
done

echo "$count images in $out; $failed failed" >&2
[ "$failed" -eq 0 ]
