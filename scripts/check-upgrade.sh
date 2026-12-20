#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
source "$ROOT/scripts/package-layout.sh"

fail() {
    echo "error: $*" >&2
    exit 1
}

newer_version() {
    local part='(0|[1-9][0-9]{0,8})' from to index
    [[ "$1" =~ ^$part\.$part\.$part$ && "$2" =~ ^$part\.$part\.$part$ ]] || return 1
    IFS=. read -r -a from <<<"$1"
    IFS=. read -r -a to <<<"$2"
    for index in 0 1 2; do
        if ((to[index] != from[index])); then
            ((to[index] > from[index]))
            return
        fi
    done
    return 1
}

self_test() {
    local team=AB12345678 hash=1234567890123456789012345678901234567890 name line summary bad
    name="Developer ID Application: Example ($team)"
    line="  1) $hash \"$name\""
    [ "$(signing_hash "$name" "$team" <<<"$line")" = "$hash" ] || fail "identity name"
    [ "$(signing_hash "$hash" "$team" <<<"$line")" = "$hash" ] || fail "identity hash"
    for bad in "" Example "${hash:0:8}" "$name"$'\n'; do
        if signing_hash "$bad" "$team" <<<"$line"; then fail "partial identity"; fi
    done
    if signing_hash "$name" "$team" <<<"$line"$'\n'"$line"; then fail "ambiguous identity"; fi
    if signing_hash "$hash" "CD12345678" <<<"$line"; then fail "wrong identity team"; fi
    summary="$(printf 'Authority=%s\nAuthority=Root\nTeamIdentifier=%s\nTimestamp=Jan 1' "$name" "$team")"
    developer_signature "$team" "$summary" || fail "signature"
    for bad in "Signature=adhoc" "${summary%Timestamp=*}" "${summary/TeamIdentifier=/Invalid=}" "Authority=Other"$'\n'"$summary"; do
        if developer_signature "$team" "$bad"; then fail "bad signature"; fi
    done
    if developer_signature CD12345678 "$summary"; then fail "different team"; fi
    newer_version 1.9.9 1.10.0 || fail "minor version order"
    newer_version 1.0.0 1.0.1 || fail "patch version order"
    newer_version 0.8.9 1.0.0 || fail "major version order"
    for bad in 1.10.0 1.9.9 0.11.0 1.010.1 1.10 1.10.1-beta 2.x.1; do
        if newer_version 1.10.0 "$bad"; then fail "invalid upgrade"; fi
    done
    echo "Upgrade fixture checks passed"
}

check_bundle() {
    local app="$1" plist="$1/Contents/Info.plist" bin version
    [ -d "$app" ] && [ ! -L "$app" ] || fail "expected an application bundle"
    local special
    special="$(find "$app" ! -type d ! -type f -print)" || fail "cannot inspect the bundle"
    [ -z "$special" ] || fail "unexpected file type"
    codesign --verify --deep --strict "$app" || fail "invalid bundle signature"
    [ "$(plutil -extract CFBundleIdentifier raw "$plist")" = "$BUNDLE_ID" ] || fail "bundle identity"
    [ "$(plutil -extract CFBundleExecutable raw "$plist")" = "$BUNDLE_EXECUTABLE" ] || fail "main executable"
    version="$(plutil -extract CFBundleShortVersionString raw "$plist")" || fail "bundle version"
    [ "$(plutil -extract CFBundleVersion raw "$plist")" = "$version" ] || fail "version mismatch"
    for bin in "${BINS[@]}"; do
        verify_code_signature "$app/Contents/MacOS/$bin" "$bin" developer-id
    done
    xcrun stapler validate "$app" >&2 || fail "invalid notarization ticket"
    printf '%s\n' "$version"
}

if [ "$#" = 1 ] && [ "$1" = --self-test ]; then
    self_test
    exit 0
fi
[ "$#" = 2 ] || fail "usage: scripts/check-upgrade.sh INSTALLED.app CANDIDATE.app"
valid_team "${SVALNIR_TEAM_ID:-}" || fail "set SVALNIR_TEAM_ID to the expected team"
installed="$(check_bundle "$1")"
candidate="$(check_bundle "$2")"
newer_version "$installed" "$candidate" || fail "expected a later release of Svalnir"
echo "Verified signed upgrade from $installed to $candidate. Check the stopped state with the candidate CLI."
