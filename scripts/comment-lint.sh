#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
export LC_ALL=C

readonly RULES=scripts/comment-lint.yml
readonly BASELINE=scripts/comment-baseline.txt

usage() {
    cat >&2 <<'EOF'
Usage: scripts/comment-lint.sh [check|update [--allow-increase]|count|list FILE...|strip FILE...]

Ratchet on comment lines in tracked Rust and shell files. The rules are in
scripts/comment-lint.yml; `// SAFETY: `, `// design-lint: allow(`, shebangs,
and `# shellcheck ` directives are not counted.

  check   (default) fail when a file has more comment lines than its line in
          scripts/comment-baseline.txt (a file with no line has 0), or fewer
          (the baseline is stale: run `update`)
  update  write the current counts to the baseline; refused when a file has
          more comment lines than the baseline permits, unless
          --allow-increase is given (only to seed the baseline)
  count   print the total number of comment lines
  list    print FILE:LINE for each comment line of the given files
  strip   delete each counted comment of the given files; classify them first
EOF
}

lint_files() {
    git ls-files -z --cached --others --exclude-standard -- '*.rs' '*.sh' \
        ':(exclude).claude/skills' ':(exclude).agents/skills' ':(exclude)scripts/fixtures'
}

comment_lines() {
    ast-grep scan --rule "$RULES" --json=stream "$@" |
        jq -r '.file as $f | .range as $r
            | ($r.end.line - (if $r.end.column == 0 then 1 else 0 end)) as $e
            | range($r.start.line; $e + 1) | "\($f):\(. + 1)"' |
        sort -u
}

current_counts() {
    lint_files | xargs -0 -r ast-grep scan --rule "$RULES" --json=stream |
        jq -r '.file as $f | .range as $r
            | ($r.end.line - (if $r.end.column == 0 then 1 else 0 end)) as $e
            | range($r.start.line; $e + 1) | "\($f):\(.)"' |
        sort -u | cut -d: -f1 | uniq -c | awk '{print $1, $2}' | sort -k2
}

differences() {
    join -1 2 -2 2 -a 1 -a 2 -e 0 -o 0,1.1,2.1 \
        <(current_counts) <(sort -k2 "$BASELINE") |
        awk '$2 != $3'
}

command -v ast-grep >/dev/null || { echo "error: 'ast-grep' is not installed; see CONTRIBUTING.md#static-checks" >&2; exit 127; }
command -v jq >/dev/null || { echo "error: 'jq' is not installed" >&2; exit 127; }

case "${1:-check}" in
check)
    status=0
    while read -r path current allowed; do
        if [ "$current" -gt "$allowed" ]; then
            echo "error: $path has $current comment lines; the baseline permits $allowed" >&2
            comment_lines "$path" | sed 's/^/  /' >&2
            status=1
        else
            echo "error: $path has $current comment lines, fewer than the baseline $allowed; run scripts/comment-lint.sh update" >&2
            status=1
        fi
    done < <(differences)
    exit "$status"
    ;;
update)
    if [ "${2:-}" = --allow-increase ] || differences | awk '$2 > $3 { found = 1; print "error: " $1 " has " $2 " comment lines; the baseline permits " $3 > "/dev/stderr" } END { exit found }'; then
        current_counts > "$BASELINE"
    else
        exit 1
    fi
    ;;
count)
    current_counts | awk '{n += $1} END {print n + 0}'
    ;;
list)
    shift
    comment_lines "$@"
    ;;
strip)
    shift
    [ "$#" -gt 0 ] || { usage; exit 2; }
    ast-grep scan --rule "$RULES" --json=stream "$@" |
        jq -r '"\(.file)\t\(.range.byteOffset.start)\t\(.range.byteOffset.end)"' |
        perl -e '
            my %cuts;
            while (<STDIN>) { chomp; my ($f, $s, $e) = split /\t/; push @{$cuts{$f}}, [$s, $e]; }
            for my $f (keys %cuts) {
                open my $in, "<:raw", $f or die "$f: $!";
                local $/; my $t = <$in>; close $in;
                for my $c (sort { $b->[0] <=> $a->[0] } @{$cuts{$f}}) {
                    my ($s, $e) = @$c;
                    $s-- while $s > 0 && substr($t, $s - 1, 1) =~ /[ \t]/;
                    if ($s == 0 || substr($t, $s - 1, 1) eq "\n") {
                        if (substr($t, $e - 1, 1) ne "\n") {
                            $e++ while $e < length($t) && substr($t, $e, 1) =~ /[ \t]/;
                            $e++ if $e < length($t) && substr($t, $e, 1) eq "\n";
                        }
                    } elsif (substr($t, $e - 1, 1) eq "\n") {
                        $e--;
                    }
                    substr($t, $s, $e - $s) = "";
                }
                open my $out, ">:raw", $f or die "$f: $!";
                print $out $t; close $out;
            }'
    ;;
-h | --help)
    usage
    ;;
*)
    usage
    exit 2
    ;;
esac
