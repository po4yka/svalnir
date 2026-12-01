#!/usr/bin/env bash
# Design-token lint of the GPUI client (DESIGN.md section 2).
#
# Usage: scripts/design-lint.sh [--self-test] [FILE...]
#
# With no FILE, check each Rust file below crates/svalnir-gui/src, except the
# theme module (crates/svalnir-gui/src/theme/, which has the tokens and the
# motion constants) and the test code. Report each line with a literal that
# must be a token:
#
#   color     a literal color: hex(0x..), hex_alpha(0x..), rgb(0x..),
#             rgba(0x..), or hsla(<number>..)
#   font      a literal font size: .text_size(px(<number>)) or a GPUI font
#             size shorthand such as .text_sm()
#   size      px(<number>) with a value outside the spacing scale
#             (0, 4, 8, 12, 16, 24 px), in a line with no font or radius
#             violation
#   radius    .rounded(px(<number>)), Corners::all(px(<number>)), or a GPUI
#             radius shorthand such as .rounded_md(); .rounded_full() is the
#             pill of DESIGN.md
#   duration  a literal Duration in milliseconds, microseconds, nanoseconds,
#             or fractional seconds (a motion duration is in theme::motion)
#
# A marker comment permits one line, with a reason:
#
#   // design-lint: allow(<reason>)
#
# on the line itself or alone on the line directly above it. A marker with no
# reason permits nothing. Test code is not checked: a file named tests.rs,
# *_tests.rs, or test_support.rs, and each line after a top-level
# #[cfg(test)].
#
# --self-test runs the lint on the fixtures in scripts/fixtures/design-lint:
# each line of violations.rs that ends with "// expect: RULE" must give that
# rule and no other line may give one; allowed.rs must pass.

set -euo pipefail

cd "$(dirname "$0")/.."

readonly SOURCE_DIR=crates/svalnir-gui/src
readonly FIXTURE_DIR=scripts/fixtures/design-lint

# Print one line "FILE:LINE:RULE:TEXT" for each violation in the files.
lint_files() {
    perl -e '
use strict;
use warnings;

my %scale = map { $_ => 1 } (0, 4, 8, 12, 16, 24);
my $marker = qr{//\s*design-lint:\s*allow\(\s*[^)\s][^)]*\)};

for my $file (@ARGV) {
    open(my $fh, "<", $file) or die "cannot read $file: $!\n";
    my $previous_marker = 0;
    my $line_number = 0;
    while (my $line = <$fh>) {
        $line_number++;
        last if $line =~ /^#\[cfg\(test\)\]/;
        my $allowed = $previous_marker || ($line =~ $marker);
        # A marker alone on its line permits the next line.
        $previous_marker = ($line =~ /^\s*$marker\s*$/) ? 1 : 0;
        my $code = $line;
        $code =~ s{//.*$}{};
        next if $allowed;
        my @rules;
        push @rules, "color"
            if $code =~ /\b(?:hex|hex_alpha|rgb|rgba)\(\s*0x/
            || $code =~ /\bhsla\(\s*-?[0-9.]/;
        my $font = $code =~ /\.text_size\(\s*(?:px|rems)\(\s*-?[0-9]/
            || $code =~ /\.text_(?:xs|sm|base|lg|xl|2xl|3xl)\(\)/;
        push @rules, "font" if $font;
        my $radius = !$font && $code =~ /\.rounded(?:_[a-z]+)?\(\s*px\(\s*[0-9]/
            || $code =~ /\.rounded(?:_[a-z]+)?_(?:xs|sm|md|lg|xl|2xl|3xl)\(\)/
            || $code =~ /\bCorners::all\(\s*px\(\s*[0-9]/;
        push @rules, "radius" if $radius;
        while (!$radius && !$font && $code =~ /\bpx\(\s*(-?[0-9][0-9_]*(?:\.[0-9_]+)?)\s*\)/g) {
            (my $value = $1) =~ s/_//g;
            if (!exists $scale{abs($value) + 0}) {
                push @rules, "size";
                last;
            }
        }
        push @rules, "duration"
            if $code =~ /Duration::from_(?:millis|micros|nanos|secs_f32|secs_f64)\(\s*[0-9]/;
        for my $rule (@rules) {
            (my $text = $line) =~ s/^\s+|\s+$//g;
            print "$file:$line_number:$rule:$text\n";
        }
    }
    close($fh);
}
' "$@"
}

# The checked files of the client, NUL-separated.
source_files() {
    git ls-files -z --cached --others --exclude-standard -- "$SOURCE_DIR/*.rs" |
        while IFS= read -r -d '' file; do
            case "$file" in
            "$SOURCE_DIR"/theme/* | */tests.rs | *_tests.rs | */test_support.rs) ;;
            *) printf '%s\0' "$file" ;;
            esac
        done
}

self_test() {
    local expected actual
    expected="$(perl -ne 'print "$ARGV:$.:$1\n" if m{//\s*expect:\s*(\w+)\s*$}' \
        "$FIXTURE_DIR/violations.rs" | sort)"
    actual="$(lint_files "$FIXTURE_DIR/violations.rs" | cut -d: -f1-3 | sort)"
    if [ "$expected" != "$actual" ]; then
        echo "error: the design lint does not report the expected lines of $FIXTURE_DIR/violations.rs" >&2
        diff <(printf '%s\n' "$expected") <(printf '%s\n' "$actual") >&2 || true
        return 1
    fi
    actual="$(lint_files "$FIXTURE_DIR/allowed.rs")"
    if [ -n "$actual" ]; then
        echo "error: the design lint reports lines of $FIXTURE_DIR/allowed.rs" >&2
        printf '%s\n' "$actual" >&2
        return 1
    fi
}

main() {
    local -a files=()
    local report
    if [ "${1:-}" = "--self-test" ]; then
        self_test
        return
    fi
    if [ "$#" -gt 0 ]; then
        files=("$@")
    else
        while IFS= read -r -d '' file; do
            files+=("$file")
        done < <(source_files)
    fi
    if [ "${#files[@]}" -eq 0 ]; then
        return 0
    fi
    report="$(lint_files "${files[@]}")"
    if [ -n "$report" ]; then
        printf '%s\n' "$report" >&2
        echo "error: $(printf '%s\n' "$report" | wc -l | tr -d ' ') literal(s) must be design tokens;" \
            "use a token of crates/svalnir-gui/src/theme, or add '// design-lint: allow(<reason>)';" \
            "see CONTRIBUTING.md#static-checks" >&2
        return 1
    fi
}

main "$@"
