#!/usr/bin/env bash
# Add the evidence files of a host run to docs/evidence/RUN/, and check the
# tracked evidence directories: docs/VALIDATION.md section 12, "Tracked
# evidence files".
#
# Usage:
#   scripts/evidence.sh add RUN [--approve-image] [--value TEXT=TOKEN]...
#       [--home DIR] [--user NAME] [--no-host-values] [--root DIR] FILE...
#   scripts/evidence.sh check [--root DIR]
#   scripts/evidence.sh --self-test
#
# add copies each FILE into docs/evidence/RUN/ (RUN: letters, digits, ".",
# "_", and "-"). It does not replace a file that is there. In each text
# file (no NUL byte in its first 8000 bytes) it replaces each listed value
# before it writes the copy:
#   - the home directory with "~";
#   - the full name of the user with "<user-name>", and the user name with
#     "<user>";
#   - the host name, the local host name, and the computer name with
#     "<host>";
#   - the hardware UUID with "<hardware-uuid>", the serial number with
#     "<serial>", and the provisioning UDID with "<udid>";
#   - each --value TEXT with its TOKEN.
# The values come from the host (id, hostname, scutil, ioreg) unless
# --home, --user, or --no-host-values replaces them. A value shorter than
# three characters stops the script: its replacement would change other
# text. After the replacement, the script searches the copy for each value
# again and for a path in /Users, and stops when it finds one. An image
# (PNG, JPEG, GIF, TIFF, HEIC, WebP) cannot be examined, so the script
# refuses it unless --approve-image says that the owner examined each image
# of the call; it then records the name, the SHA-256, and the date in
# approved-images.txt of the run. Another binary file is refused.
#
# check fails for a run directory (a directory directly in the root, by
# default docs/evidence) whose files are larger than 20 MiB together, and
# for a text file with a path in /Users other than /Users/Shared, or with
# the home directory of the host that runs the check.
#
# --self-test runs add and check against fixtures in a temporary directory.

set -euo pipefail

readonly SIZE_LIMIT=$((20 * 1024 * 1024))

repo_root="$(cd "$(dirname "$0")/.." && pwd -P)"
script="$repo_root/scripts/evidence.sh"

fail() {
    printf 'evidence: %s\n' "$*" >&2
    exit 1
}

usage() {
    sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
}

# 0 when FILE has no NUL byte in its first 8000 bytes.
is_text() {
    perl -e 'read(STDIN, my $b, 8000); exit($b =~ /\0/ ? 1 : 0)' <"$1"
}

# 0 when FILE starts with the signature of an image format.
is_image() {
    perl -e '
        read(STDIN, my $b, 16);
        exit 0 if $b =~ /\A\x89PNG\r\n\x1a\n/;
        exit 0 if $b =~ /\A\xff\xd8\xff/;
        exit 0 if $b =~ /\AGIF8[79]a/;
        exit 0 if $b =~ /\A(?:II\x2a\x00|MM\x00\x2a)/;
        exit 0 if $b =~ /\A.{4}ftyp(?:heic|heix|mif1|avif)/s;
        exit 0 if $b =~ /\ARIFF.{4}WEBP/s;
        exit 1;
    ' <"$1"
}

sha256() {
    if command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | cut -d' ' -f1
    else
        sha256sum "$1" | cut -d' ' -f1
    fi
}

# --- check ------------------------------------------------------------------

# Prints each problem of the run directory DIR; returns 1 when there is one.
check_run() {
    local run="$1" total=0 size file status=0 host_home="${HOME:-}"
    while IFS= read -r -d '' file; do
        size="$(wc -c <"$file" | tr -d ' ')"
        total=$((total + size))
        is_text "$file" || continue
        if ! HOST_HOME="$host_home" perl -ne '
            BEGIN { $home = $ENV{HOST_HOME}; $home = "" if $home !~ m{\A/[^/]+/[^/]+}; }
            if (m{/Users/(?!Shared(?:[/\s"\x27<>]|\z))[^/\s"\x27<>]+} || ($home ne "" && index($_, $home) >= 0)) {
                print "$ARGV:$.: a path of a home directory\n";
                $found = 1;
            }
            END { exit($found ? 1 : 0) }
        ' "$file"; then
            status=1
        fi
    done < <(find "$run" -type f -print0)
    if [ "$total" -gt "$SIZE_LIMIT" ]; then
        printf '%s: %s bytes, above the limit of %s bytes (20 MiB)\n' "$run" "$total" "$SIZE_LIMIT"
        status=1
    fi
    return "$status"
}

check() {
    local root="$repo_root/docs/evidence" run status=0
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --root) root="${2:?--root needs a directory}"; shift 2 ;;
            *) fail "unknown argument of check: $1" ;;
        esac
    done
    [ -d "$root" ] || fail "the evidence root $root does not exist"
    for run in "$root"/*/; do
        [ -d "$run" ] || continue
        check_run "${run%/}" || status=1
    done
    [ "$status" -eq 0 ] || fail "the evidence check failed; run scripts/evidence.sh add to redact a file, and keep a run below 20 MiB"
}

# --- add --------------------------------------------------------------------

# The replacement pairs, one "VALUE<TAB>TOKEN" on each line, longest value
# first. Set by collect_values.
pairs=""

add_pair() {
    local value="$1" token="$2"
    [ -n "$value" ] || return 0
    case "$value" in *$'\t'* | *$'\n'*) fail "a value with a tab or a line break cannot be replaced" ;; esac
    [ "${#value}" -ge 3 ] || fail "the value '$value' (for $token) is shorter than three characters; its replacement would change other text, so redact the files by hand"
    printf '%s\t%s\n' "$value" "$token" >>"$pairs"
}

host_value() {
    "$@" 2>/dev/null || true
}

collect_values() {
    local home="$1" user="$2" use_host="$3"
    shift 3
    local value token
    if [ "$use_host" -eq 1 ]; then
        [ -n "$home" ] || home="${HOME:-}"
        [ -n "$user" ] || user="$(id -un)"
        add_pair "$(host_value id -F)" '<user-name>'
        add_pair "$(host_value hostname)" '<host>'
        add_pair "$(host_value hostname -s)" '<host>'
        if command -v scutil >/dev/null 2>&1; then
            add_pair "$(host_value scutil --get ComputerName)" '<host>'
            add_pair "$(host_value scutil --get LocalHostName)" '<host>'
        fi
        if command -v ioreg >/dev/null 2>&1; then
            value="$(ioreg -rd1 -c IOPlatformExpertDevice 2>/dev/null \
                | sed -n 's/.*"IOPlatformUUID" = "\(.*\)"/\1/p')"
            add_pair "$value" '<hardware-uuid>'
            value="$(ioreg -rd1 -c IOPlatformExpertDevice 2>/dev/null \
                | sed -n 's/.*"IOPlatformSerialNumber" = "\(.*\)"/\1/p')"
            add_pair "$value" '<serial>'
        fi
        if command -v system_profiler >/dev/null 2>&1; then
            value="$(system_profiler SPHardwareDataType 2>/dev/null \
                | sed -n 's/^ *Provisioning UDID: *//p')"
            add_pair "$value" '<udid>'
        fi
    fi
    add_pair "$home" '~'
    add_pair "$user" '<user>'
    for value in "$@"; do
        token="${value#*=}"
        value="${value%%=*}"
        [ -n "$token" ] && [ "$token" != "$value" ] || fail "--value needs TEXT=TOKEN"
        add_pair "$value" "$token"
    done
    # The longest value first, so that the home directory goes before the
    # user name that it contains. Each pair once.
    perl -e '
        my %seen; my @rows = grep { !$seen{$_}++ } <STDIN>;
        print sort { length((split /\t/, $b)[0]) <=> length((split /\t/, $a)[0]) } @rows;
    ' <"$pairs" >"$pairs.sorted"
    mv "$pairs.sorted" "$pairs"
}

# Replaces each pair in SOURCE and writes TARGET; then verifies TARGET.
redact() {
    local source="$1" target="$2"
    PAIRS="$pairs" perl -e '
        open(my $fh, "<", $ENV{PAIRS}) or die "pairs: $!";
        my @pairs = map { chomp; [split /\t/, $_, 2] } <$fh>;
        local $/;
        my $text = <STDIN>;
        for my $pair (@pairs) {
            my ($value, $token) = @$pair;
            $text =~ s/\Q$value\E/$token/g;
        }
        print $text;
    ' <"$source" >"$target"
    PAIRS="$pairs" perl -e '
        open(my $fh, "<", $ENV{PAIRS}) or die "pairs: $!";
        my @values = map { chomp; (split /\t/, $_, 2)[0] } <$fh>;
        local $/;
        my $text = <STDIN>;
        for my $value (@values) {
            if (index($text, $value) >= 0) { print STDERR "a listed value is still in the copy\n"; exit 1; }
        }
        if ($text =~ m{/Users/(?!Shared(?:[/\s"\x27<>]|\z))[^/\s"\x27<>]+}) {
            print STDERR "the copy has a path of a home directory\n"; exit 1;
        }
    ' <"$target" || { rm -f "$target"; fail "$source: the redacted copy still has a value of the host; redact it by hand"; }
}

add() {
    local run="" approve=0 home="" user="" use_host=1 file name target root
    local values=() files=()
    run="${1:-}"
    [ -n "$run" ] || fail "add needs RUN"
    shift
    case "$run" in
        *[!A-Za-z0-9._-]* | . | ..) fail "RUN must have only letters, digits, '.', '_', and '-'" ;;
    esac
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --approve-image) approve=1; shift ;;
            --value) values+=("${2:?--value needs TEXT=TOKEN}"); shift 2 ;;
            --home) home="${2:?--home needs a directory}"; shift 2 ;;
            --user) user="${2:?--user needs a name}"; shift 2 ;;
            --no-host-values) use_host=0; shift ;;
            --root) root="${2:?--root needs a directory}"; shift 2 ;;
            --) shift; files+=("$@"); break ;;
            -*) fail "unknown option of add: $1" ;;
            *) files+=("$1"); shift ;;
        esac
    done
    [ "${#files[@]}" -gt 0 ] || fail "add needs one or more FILE"
    root="${root:-$repo_root/docs/evidence}"
    pairs="$(mktemp "${TMPDIR:-/tmp}/evidence-pairs.XXXXXX")"
    trap 'rm -f "$pairs"' EXIT
    collect_values "$home" "$user" "$use_host" "${values[@]+"${values[@]}"}"
    mkdir -p "$root/$run"
    for file in "${files[@]}"; do
        [ -f "$file" ] && [ ! -L "$file" ] || fail "$file is not a regular file"
        name="$(basename "$file")"
        target="$root/$run/$name"
        [ ! -e "$target" ] || fail "$target exists; the script does not replace a file"
        if is_image "$file"; then
            [ "$approve" -eq 1 ] \
                || fail "$file is an image, which the script cannot examine; examine it, then add it again with --approve-image"
            cp "$file" "$target"
            printf '%s\t%s\t%s\n' "$name" "$(sha256 "$target")" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
                >>"$root/$run/approved-images.txt"
            printf 'added %s (image, approved by the owner)\n' "$target"
        elif is_text "$file"; then
            redact "$file" "$target"
            printf 'added %s (redacted)\n' "$target"
        else
            fail "$file is a binary file that is not an image; add a text form of it"
        fi
    done
}

# --- Self-test --------------------------------------------------------------

self_test_dir=""

self_test() {
    local dir status
    dir="$(mktemp -d "${TMPDIR:-/tmp}/evidence-self-test.XXXXXX")"
    self_test_dir="$dir"
    trap 'rm -rf "$self_test_dir"' EXIT
    mkdir -p "$dir/source" "$dir/root"

    # A fixture log with each listed value.
    cat >"$dir/source/agent.log" <<'EOF'
started by fixtureuser (Fixture Person) on fixture-host.local
state directory /Users/fixtureuser/Library/Application Support/Svalnir
hardware 01234567-89AB-CDEF-0123-456789ABCDEF serial C02FIXTURE01
shared file /Users/Shared/fixture.txt
EOF
    "$script" add run-a --root "$dir/root" --no-host-values --home /Users/fixtureuser --user fixtureuser \
        --value 'Fixture Person=<user-name>' --value 'fixture-host.local=<host>' \
        --value '01234567-89AB-CDEF-0123-456789ABCDEF=<hardware-uuid>' --value 'C02FIXTURE01=<serial>' \
        "$dir/source/agent.log" >/dev/null
    cat >"$dir/expected.log" <<'EOF'
started by <user> (<user-name>) on <host>
state directory ~/Library/Application Support/Svalnir
hardware <hardware-uuid> serial <serial>
shared file /Users/Shared/fixture.txt
EOF
    diff "$dir/expected.log" "$dir/root/run-a/agent.log" >/dev/null \
        || fail "self-test: the redaction of the fixture log differs from the expected text"
    echo "self-test: the redaction replaces each listed value: ok"

    # An image needs the approval of the owner.
    printf '\x89PNG\r\n\x1a\nfixture' >"$dir/source/screen.png"
    set +e
    "$script" add run-a --root "$dir/root" --no-host-values --home /Users/fixtureuser \
        "$dir/source/screen.png" >/dev/null 2>&1
    status=$?
    set -e
    if [ "$status" -eq 0 ] || [ -e "$dir/root/run-a/screen.png" ]; then
        fail "self-test: an image with no approval was added"
    fi
    "$script" add run-a --root "$dir/root" --no-host-values --home /Users/fixtureuser --approve-image \
        "$dir/source/screen.png" >/dev/null
    grep -q '^screen.png	' "$dir/root/run-a/approved-images.txt" \
        || fail "self-test: the approval of the image is not recorded"
    echo "self-test: an image needs the approval: ok"

    # A value of the host that stays (here: a path in another home
    # directory) stops the add.
    printf 'path /Users/otheruser/file\n' >"$dir/source/other.log"
    set +e
    "$script" add run-a --root "$dir/root" --no-host-values --home /Users/fixtureuser \
        "$dir/source/other.log" >/dev/null 2>&1
    status=$?
    set -e
    if [ "$status" -eq 0 ] || [ -e "$dir/root/run-a/other.log" ]; then
        fail "self-test: a copy with a home path was added"
    fi
    echo "self-test: a copy with a home path is refused: ok"

    # The check passes for the redacted run.
    "$script" check --root "$dir/root" >/dev/null 2>&1 || fail "self-test: the check failed for the redacted run"
    echo "self-test: the check passes for a redacted run: ok"

    # The check fails for a file with a home path.
    mkdir -p "$dir/root/run-b"
    printf 'log of /Users/fixtureuser/project\n' >"$dir/root/run-b/raw.log"
    set +e
    "$script" check --root "$dir/root" >"$dir/check.out" 2>&1
    status=$?
    set -e
    if [ "$status" -eq 0 ] || ! grep -q 'raw.log:1: a path of a home directory' "$dir/check.out"; then
        fail "self-test: the check passed for a file with a home path"
    fi
    rm -r "$dir/root/run-b"
    echo "self-test: the check fails for a home path: ok"

    # The check fails for a run above the size limit.
    mkdir -p "$dir/root/run-c"
    head -c $((SIZE_LIMIT / 2 + 1)) /dev/zero >"$dir/root/run-c/part1.bin"
    head -c $((SIZE_LIMIT / 2 + 1)) /dev/zero >"$dir/root/run-c/part2.bin"
    set +e
    "$script" check --root "$dir/root" >"$dir/check.out" 2>&1
    status=$?
    set -e
    if [ "$status" -eq 0 ] || ! grep -q 'above the limit' "$dir/check.out"; then
        fail "self-test: the check passed for a run above 20 MiB"
    fi
    echo "self-test: the check fails above 20 MiB: ok"
    echo "self-test: passed"
}

# --- Main -------------------------------------------------------------------

case "${1:-}" in
    add) shift; add "$@" ;;
    check) shift; check "$@" ;;
    --self-test) self_test ;;
    -h | --help | '') usage ;;
    *) fail "unknown command: $1" ;;
esac
