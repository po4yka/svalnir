#!/usr/bin/env bash
# Run the repository static checks.
#
# Usage: scripts/check.sh [STEP...]
# With no STEP, run all steps in order. Steps:
#   fmt        rustfmt formatting
#   clippy     Clippy on all targets, warnings are errors
#   test       workspace tests
#   doc        rustdoc, warnings are errors
#   deny       cargo-deny: advisories, licenses, bans, sources; and for the
#              lockfile of fuzz/ with fuzz/deny.toml (deny.toml and NCSA)
#   typos      spelling in code and documents
#   links      relative links and heading anchors in Markdown (offline)
#   workflows  actionlint and zizmor on GitHub Actions workflows
#   shell      shellcheck on shell scripts, and the self-test of the layout
#              check that scripts/package.sh runs before it signs
#   design     design-token lint of the GPUI client (scripts/design-lint.sh)
#   comments   comment-line ratchet (scripts/comment-lint.sh, ast-grep)
#   pins/icon  agent skill pins and editable app icon assets, respectively
#   evidence   tracked evidence of host runs: size limit and home paths
#              (scripts/evidence.sh, with its self-test first)
#   promotion  self-test of the exclusion and release steps of
#              scripts/xcode-promotion-run.sh with a debug svalnir (macOS)
#
# Cargo commands that resolve dependencies use --locked. The script does not
# change files.

set -euo pipefail

cd "$(dirname "$0")/.."

readonly ALL_STEPS=(fmt clippy test doc deny typos links workflows shell design comments pins icon evidence promotion)

require() {
    local tool="$1"
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "error: '$tool' is not installed; see CONTRIBUTING.md#static-checks" >&2
        exit 127
    fi
}

# Print tracked and untracked, not ignored files that match the pathspecs, NUL-separated.
repo_files() {
    git ls-files -z --cached --others --exclude-standard -- "$@"
}

# Check that the gpui-kit skills are at the tag of the gpui-kit dependency, and
# that .agents/skills has one link for each skill in .claude/skills.
check_pins() {
    local version skill name
    version="$(sed -n 's/^gpui-kit = "=\(.*\)"$/\1/p' Cargo.toml)"
    if [ -z "$version" ]; then
        echo "error: Cargo.toml has no exact gpui-kit requirement" >&2
        return 1
    fi
    for skill in gpui-kit gpui-kit-design-guides; do
        if ! grep -q "^    github-pinned: v${version}\$" ".claude/skills/$skill/SKILL.md"; then
            echo "error: skill '$skill' is not pinned to v${version}; see \"Agent skills\" in AGENTS.md" >&2
            return 1
        fi
    done
    for skill in .claude/skills/*/; do
        name="$(basename "$skill")"
        if [ "$(readlink ".agents/skills/$name")" != "../../.claude/skills/$name" ]; then
            echo "error: .agents/skills/$name is not a link to the skill in .claude/skills" >&2
            return 1
        fi
    done
    for skill in .agents/skills/*; do
        if [ ! -f "$skill/SKILL.md" ]; then
            echo "error: $skill does not resolve to a skill" >&2
            return 1
        fi
    done
}

run_step() {
    case "$1" in
    fmt)
        cargo fmt --all --check
        ;;
    clippy)
        cargo clippy --workspace --all-targets --locked -- -D warnings
        ;;
    test)
        cargo test --workspace --locked
        ;;
    doc)
        RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
        ;;
    deny)
        require cargo-deny
        cargo deny --locked check
        # fuzz/ is its own workspace with its own Cargo.lock, so the check
        # of the root workspace does not read it. Its policy fuzz/deny.toml
        # is deny.toml with the license NCSA of libfuzzer-sys added; fuzz/
        # is in no artifact. The ignored advisory of gpui-kit does not occur
        # in its graph.
        if ! diff <(sed '1,4d' fuzz/deny.toml | grep -v -e '"NCSA",' -e 'libfuzzer-sys bundles') deny.toml >/dev/null; then
            echo "error: fuzz/deny.toml differs from deny.toml in more than the license NCSA" >&2
            exit 1
        fi
        cargo deny --manifest-path fuzz/Cargo.toml --locked --config fuzz/deny.toml check \
            --allow advisory-not-detected
        ;;
    typos)
        require typos
        typos
        ;;
    links)
        require lychee
        repo_files '*.md' ':(exclude).claude/skills' | xargs -0 -r lychee --config lychee.toml --
        ;;
    workflows)
        require actionlint
        require zizmor
        actionlint
        zizmor --offline --pedantic .github/
        ;;
    shell)
        require shellcheck
        repo_files '*.sh' | xargs -0 -r shellcheck --
        scripts/package.sh --self-test
        scripts/check-upgrade.sh --self-test
        ;;
    design)
        require perl
        scripts/design-lint.sh --self-test
        scripts/design-lint.sh
        ;;
    comments)
        require ast-grep
        require jq
        scripts/comment-lint.sh check
        ;;
    pins)
        check_pins
        ;;
    icon)
        require jq
        local icon="packaging/macos/AppIcon.icon" names name
        names="$(jq -er '
            [.. | objects | select(has("image-name")) | ."image-name"]
            | if length > 0 and all(.[];
                type == "string" and length > 0 and . != "." and . != ".."
                and (contains("/") | not) and (test("[[:cntrl:]]") | not))
              then unique[]
              else error("expected nonempty icon asset basenames")
              end
        ' "$icon/icon.json")"
        while IFS= read -r name; do
            if [ ! -f "$icon/Assets/$name" ] || [ ! -s "$icon/Assets/$name" ]; then
                printf 'error: %s/icon.json references missing or empty asset: %s\n' "$icon" "$name" >&2
                return 1
            fi
        done <<< "$names"
        ;;
    evidence)
        require perl
        scripts/evidence.sh --self-test
        scripts/evidence.sh check
        ;;
    promotion)
        cargo build -p svalnir-cli --bin svalnir --locked
        scripts/xcode-promotion-run.sh --self-test --bin "${CARGO_TARGET_DIR:-target}/debug"
        ;;
    *)
        echo "error: unknown step '$1'; steps: ${ALL_STEPS[*]}" >&2
        exit 2
        ;;
    esac
}

if [ "$#" -eq 0 ]; then
    set -- "${ALL_STEPS[@]}"
fi

for step in "$@"; do
    echo "==> $step" >&2
    run_step "$step"
done
