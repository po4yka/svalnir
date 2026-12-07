#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

usage() {
    cat >&2 <<'EOF'
Usage: scripts/bench-compare.sh BASE_REV HEAD_REV [--out DIRECTORY]
       scripts/bench-compare.sh --compare BASE.json HEAD.json [BUDGETS.toml...]
       scripts/bench-compare.sh --self-test

Runs the scan benchmark (svalnir-bench suites, scan suite) and the render
benchmarks of svalnir-gui (benches/render.rs) at two revisions, in temporary
Git worktrees, and compares the results with the budgets. Exit status: 0 when
no measure is a regression, over its budget, or missing in the head; 1 when
one is; 2 for a usage error. The report has one line for each measure and is
also written to DIRECTORY/report.txt. The comparison program is the
svalnir-bench of the head revision.

  --compare   compare two result files that a run wrote (results.json)
  --self-test the comparison of a fixture pair, one of which has an injected
              regression
EOF
}

fixtures=scripts/fixtures/bench-compare
bench_budgets=(crates/svalnir-bench/budgets.toml crates/svalnir-gui/benches/budgets.toml)

compare_files() {
    local bench=${SVALNIR_BENCH:-}
    local base=$1 head=$2
    shift 2
    local args=()
    local file
    for file in "$@"; do
        args+=(--budgets "$file")
    done
    if [[ -n $bench ]]; then
        "$bench" compare --base "$base" --head "$head" "${args[@]}"
    else
        cargo run --quiet --locked -p svalnir-bench -- compare --base "$base" --head "$head" "${args[@]}"
    fi
}

self_test() {
    local report status
    status=0
    report=$(compare_files "$fixtures/base.json" "$fixtures/head-ok.json" "$fixtures/budgets.toml") || status=$?
    if [[ $status -ne 0 ]]; then
        echo "self-test failed: a head within the budgets gave status $status" >&2
        echo "$report" >&2
        return 1
    fi
    status=0
    report=$(compare_files "$fixtures/base.json" "$fixtures/head-regressed.json" "$fixtures/budgets.toml") || status=$?
    if [[ $status -ne 1 ]] || ! grep -q '^REGRESSION render.history_at_bound' <<<"$report"; then
        echo "self-test failed: the injected regression gave status $status" >&2
        echo "$report" >&2
        return 1
    fi
    echo "$report"
    echo "self-test passed: the injected regression is reported and the status is 1"
}

measure_revision() {
    local revision=$1 label=$2 out=$3 work=$4
    local tree="$work/$label" target="$work/target"
    git worktree add --detach "$tree" "$revision" >&2
    rm -rf "$target/criterion"
    (
        cd "$tree"
        export CARGO_TARGET_DIR="$target"
        cargo build --release --locked -p svalnir-bench >&2
        cp "$target/release/svalnir-bench" "$out/svalnir-bench-$label"
        status=0
        "$target/release/svalnir-bench" suites --suite scan --runs 3 >"$out/$label-scan.json" || status=$?
        if [[ $status -gt 1 ]]; then
            echo "the scan benchmark failed with status $status" >&2
            exit "$status"
        fi
        if [[ -f crates/svalnir-gui/benches/render.rs ]]; then
            cargo bench --locked -p svalnir-gui --bench render -- --warm-up-time 1 --measurement-time 3 >"$out/$label-render.log" 2>&1
        fi
    )
    {
        jq '.measures[] | {measure, unit, bound, value: .worst}' "$out/$label-scan.json"
        find "$target/criterion" -path '*/new/estimates.json' 2>/dev/null | while read -r estimate; do
            jq --arg name "render.$(basename "$(dirname "$(dirname "$estimate")")")" \
                '{measure: $name, unit: "nanoseconds", bound: "maximum", value: (.mean.point_estimate | round)}' "$estimate"
        done
    } | jq -s '{results: .}' >"$out/$label-results.json"
}

run_revisions() (
    local base_rev=$1 head_rev=$2 out=$3
    local status
    work=$(mktemp -d)
    trap '
        git worktree remove --force "$work/head" 2>/dev/null || true
        git worktree remove --force "$work/base" 2>/dev/null || true
        rm -rf -- "$work"
    ' EXIT
    mkdir -p "$out"
    measure_revision "$head_rev" head "$out" "$work"
    local budgets=()
    local file
    for file in "${bench_budgets[@]}"; do
        [[ -f $work/head/$file ]] && budgets+=("$work/head/$file")
    done
    measure_revision "$base_rev" base "$out" "$work"
    status=0
    SVALNIR_BENCH="$out/svalnir-bench-head" compare_files "$out/base-results.json" "$out/head-results.json" "${budgets[@]}" | tee "$out/report.txt" || status=$?
    return "$status"
)

case "${1:-}" in
--self-test)
    self_test
    ;;
--compare)
    [[ $# -ge 3 ]] || { usage; exit 2; }
    shift
    base=$1 head=$2
    shift 2
    [[ $# -gt 0 ]] || set -- "${bench_budgets[@]}"
    compare_files "$base" "$head" "$@"
    ;;
-h | --help | '')
    usage
    exit 2
    ;;
*)
    [[ $# -ge 2 ]] || { usage; exit 2; }
    base_rev=$1 head_rev=$2
    out=target/bench-compare/$(date +%Y%m%d-%H%M%S)
    if [[ ${3:-} == --out ]]; then
        out=${4:?--out needs a directory}
    fi
    run_revisions "$base_rev" "$head_rev" "$out"
    ;;
esac
