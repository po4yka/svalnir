#!/usr/bin/env bash
# Build the macOS release artifacts into dist/ and check them.
#
# Usage: scripts/package.sh [TAG]
#        scripts/package.sh --sign-artifacts DIR [TAG]
#        scripts/package.sh --self-test
# If TAG is given, it must be "v" followed by the workspace version in
# Cargo.toml, for example v0.1.0.
#
# --sign-artifacts DIR signs existing artifacts: DIR has the two archives and
# SHA256SUMS of an earlier run of this script (for example the build job of
# the release workflow). The script verifies the checksums, extracts the
# archives, signs each executable and the app bundle again as
# SVALNIR_SIGNING says (it replaces the ad-hoc signature), notarizes when
# SVALNIR_NOTARIZE=1, and writes the archives, the checksums, and the check
# into dist/ as a build does. It runs no cargo command and no build script,
# and it takes the version from the names of the archives. Before it signs,
# the extracted tree must have exactly the entries of the layout contract,
# each a regular file or a directory. The check of the result runs with
# --no-run: the job that holds the signing identity starts no executable of
# the build job, which ran dependency build scripts. A job with no secret
# runs the full check of the signed artifacts.
#
# --self-test checks the layout check of --sign-artifacts with synthetic
# trees, on any host, and changes no file of the checkout.
#
# The workspace version must be MAJOR.MINOR.PATCH. Pre-release versions are
# not supported, because CFBundleVersion accepts integers only.
#
# Output:
#   dist/svalnir-VERSION-aarch64-apple-darwin.tar.gz      CLI, agent, helper, GUI binaries
#   dist/svalnir-VERSION-aarch64-apple-darwin-app.zip     Svalnir.app
#   dist/SHA256SUMS
# scripts/package-layout.sh has the layout of the two artifacts, and
# packaging/README.md describes it. The last step runs
# scripts/check-artifacts.sh on dist/.
#
# Environment:
#   SVALNIR_BIN_DIR         A directory with the four release executables of an
#                           earlier build. The script then runs no build, so
#                           a job with a signing identity runs no build script.
#   SOURCE_DATE_EPOCH       The time of each archive entry, in seconds. The
#                           default is the committer time of HEAD.
#   SVALNIR_SIGNING         "adhoc" (default) or "developer-id".
#   SVALNIR_SIGN_IDENTITY   With "developer-id": the name or the SHA-1 hash of
#                           a "Developer ID Application" identity in a keychain
#                           of the search list.
#   SVALNIR_NOTARIZE        "1" sends the signed artifacts to the Apple notary
#                           service and staples the ticket to Svalnir.app. It
#                           needs "developer-id" signing.
#   SVALNIR_NOTARY_PROFILE  With SVALNIR_NOTARIZE=1: the keychain profile that
#                           `xcrun notarytool store-credentials` made.
#   SVALNIR_NOTARY_KEYCHAIN Optional, with SVALNIR_NOTARIZE=1: the keychain
#                           that has the profile, for example a temporary
#                           keychain of a CI job. Default: the search list.
#
# By default the artifacts are not signed with a Developer ID and are not
# notarized: each executable and the app bundle have an ad-hoc signature with
# the hardened runtime. The script runs on macOS and needs jq and cargo-about.

set -euo pipefail

cd "$(dirname "$0")/.."
# The physical path: rustc sees it, and the path replacement must match it.
cd "$(pwd -P)"

# shellcheck source=scripts/package-layout.sh
source scripts/package-layout.sh

readonly DIST="dist"
readonly ENTITLEMENTS_DIR="packaging/macos/entitlements"
readonly SIGNING="${SVALNIR_SIGNING:-adhoc}"
readonly NOTARIZE="${SVALNIR_NOTARIZE:-0}"

# The arguments of each notarytool call that names the credentials.
NOTARY_ARGS=()

fail() {
    echo "error: $*" >&2
    exit 1
}

# Stop before the build when the signing configuration is not complete.
check_signing_configuration() {
    case "$SIGNING" in
    adhoc)
        [ -z "${SVALNIR_SIGN_IDENTITY:-}" ] ||
            fail "SVALNIR_SIGN_IDENTITY is set, but SVALNIR_SIGNING is not 'developer-id'"
        ;;
    developer-id)
        [ -n "${SVALNIR_SIGN_IDENTITY:-}" ] ||
            fail "SVALNIR_SIGNING=developer-id needs SVALNIR_SIGN_IDENTITY; no signing identity is configured"
        # Exactly one valid identity must match, so that codesign cannot use
        # a different certificate. The signature then uses its SHA-1 hash.
        local identities matches
        identities="$(security find-identity -v -p codesigning)" ||
            fail "cannot read the signing identities of the keychain search list"
        matches="$(grep -F -- "$SVALNIR_SIGN_IDENTITY" <<<"$identities" | grep -F '"Developer ID Application: ' || true)"
        [ -n "$matches" ] ||
            fail "no valid 'Developer ID Application' identity '$SVALNIR_SIGN_IDENTITY' is in the keychain search list"
        [ "$(wc -l <<<"$matches" | tr -d ' ')" = "1" ] ||
            fail "SVALNIR_SIGN_IDENTITY '$SVALNIR_SIGN_IDENTITY' matches more than one identity; give the SHA-1 hash"
        SIGN_HASH="$(awk '{ print $2 }' <<<"$matches")"
        [[ "$SIGN_HASH" =~ ^[0-9A-F]{40}$ ]] || fail "cannot read the SHA-1 hash of the signing identity"
        ;;
    *)
        fail "SVALNIR_SIGNING is '$SIGNING'; use 'adhoc' or 'developer-id'"
        ;;
    esac
    case "$NOTARIZE" in
    0) ;;
    1)
        [ "$SIGNING" = "developer-id" ] ||
            fail "SVALNIR_NOTARIZE=1 needs SVALNIR_SIGNING=developer-id; the notary service refuses an ad-hoc signature"
        [ -n "${SVALNIR_NOTARY_PROFILE:-}" ] ||
            fail "SVALNIR_NOTARIZE=1 needs SVALNIR_NOTARY_PROFILE; no notary credentials are configured"
        NOTARY_ARGS=(--keychain-profile "$SVALNIR_NOTARY_PROFILE")
        if [ -n "${SVALNIR_NOTARY_KEYCHAIN:-}" ]; then
            [ -f "$SVALNIR_NOTARY_KEYCHAIN" ] || fail "SVALNIR_NOTARY_KEYCHAIN '$SVALNIR_NOTARY_KEYCHAIN' is not a file"
            NOTARY_ARGS+=(--keychain "$SVALNIR_NOTARY_KEYCHAIN")
        fi
        # This call needs the network. It fails for a profile that does not
        # exist and for credentials that the notary service refuses.
        xcrun notarytool history "${NOTARY_ARGS[@]}" >/dev/null 2>&1 ||
            fail "the keychain profile '$SVALNIR_NOTARY_PROFILE' is not usable with the notary service"
        ;;
    *)
        fail "SVALNIR_NOTARIZE is '$NOTARIZE'; use '0' or '1'"
        ;;
    esac
}

# Sign one executable or one bundle: sign_code PATH IDENTIFIER EXECUTABLE_NAME.
# Each signature has the hardened runtime and the entitlements file of the
# executable. An ad-hoc signature has no timestamp, so it is the same for the
# same input. A Developer ID signature has a secure timestamp, which the
# notary service requires.
sign_code() {
    local path="$1" identifier="$2" entitlements="$ENTITLEMENTS_DIR/$3.entitlements"
    local identity=(--sign - --timestamp=none)
    if [ "$SIGNING" = "developer-id" ]; then
        identity=(--sign "$SIGN_HASH" --timestamp)
    fi
    [ -f "$entitlements" ] || fail "no entitlements file '$entitlements'"
    codesign --force "${identity[@]}" \
        --identifier "$identifier" \
        --options runtime \
        --entitlements "$entitlements" \
        "$path"
}

# Send one zip file to the notary service and wait for the result.
# TODO(npochaev): run the developer-id and notarization steps with a real
# identity; no run of them exists, because the project has no Developer ID.
# The exit status of `notarytool` is not sufficient: the result must be
# "Accepted".
notarize() {
    local result status id
    result="$(xcrun notarytool submit "$1" "${NOTARY_ARGS[@]}" --wait --output-format json)" ||
        fail "the notary service did not accept the request for $(basename "$1")"
    status="$(jq -r '.status // empty' <<<"$result")"
    if [ "$status" != "Accepted" ]; then
        id="$(jq -r '.id // empty' <<<"$result")"
        [ -z "$id" ] || xcrun notarytool log "$id" "${NOTARY_ARGS[@]}" >&2 || true
        fail "the notary service gave the result '${status:-unknown}' for $(basename "$1")"
    fi
}

# Give each staged entry the same mode and time on each host.
normalize() {
    find "$1" -type d -exec chmod 755 {} +
    find "$1" -type f -exec chmod 644 {} +
    find "$1" -type f \( -path '*/bin/*' -o -path '*/Contents/MacOS/*' \) -exec chmod 755 {} +
    find "$1" -exec env TZ=UTC touch -h -t "$STAMP" {} +
}

# Write a zip archive of one staged directory: zip_tree DIRECTORY OUTPUT.
# The entries are in a fixed order, with UTC times and no extra field.
zip_tree() {
    local parent base output
    parent="$(dirname "$1")"
    base="$(basename "$1")"
    output="$(cd "$(dirname "$2")" && pwd)/$(basename "$2")"
    rm -f "$output"
    (cd "$parent" && find "$base" -print | LC_ALL=C sort | TZ=UTC zip -X -q -@ "$output")
}

# The version of the artifacts in the directory $1, from the name of its
# binaries archive. Exactly one archive of the target must be there.
artifact_version() {
    local archives=() name
    shopt -s nullglob
    archives=("$1"/svalnir-*-"$TARGET".tar.gz)
    shopt -u nullglob
    [ "${#archives[@]}" -eq 1 ] || fail "$1 must have exactly one svalnir-VERSION-$TARGET.tar.gz (it has ${#archives[@]})"
    name="$(basename "${archives[0]}" .tar.gz)"
    name="${name#svalnir-}"
    printf '%s\n' "${name%-"$TARGET"}"
}

# Make the tree of the layout contract of VERSION in DIRECTORY, with empty
# files: make_layout_tree VERSION DIRECTORY.
make_layout_tree() {
    local entry entries
    entries="$({
        archive_entries "$1"
        app_entries
    } | LC_ALL=C sort)"
    while IFS= read -r entry; do
        if grep -Fq -- "$entry/" <<<"$entries"; then
            mkdir -p "$2/$entry"
        else
            mkdir -p "$(dirname "$2/$entry")"
            : >"$2/$entry"
        fi
    done <<<"$entries"
}

# The self-test of the check that --sign-artifacts runs before it signs.
self_test() {
    local work tree name
    work="$(mktemp -d "${TMPDIR:-/tmp}/svalnir-package-test.XXXXXX")"
    # shellcheck disable=SC2064 # the path is fixed now
    trap "rm -rf '$work'" EXIT
    name="$(artifact_name 1.2.3)"
    tree="$work/good"
    make_layout_tree 1.2.3 "$tree"
    check_extracted_entries 1.2.3 "$tree" || fail "self-test: the tree of the contract was refused"
    # An extra library in the bundle.
    tree="$work/extra-app"
    make_layout_tree 1.2.3 "$tree"
    : >"$tree/Svalnir.app/Contents/MacOS/payload.dylib"
    if check_extracted_entries 1.2.3 "$tree" 2>/dev/null; then
        fail "self-test: an extra file in the bundle was accepted"
    fi
    # An extra executable in the binaries archive.
    tree="$work/extra-bin"
    make_layout_tree 1.2.3 "$tree"
    : >"$tree/$name/bin/payload"
    if check_extracted_entries 1.2.3 "$tree" 2>/dev/null; then
        fail "self-test: an extra file in the binaries archive was accepted"
    fi
    # A missing executable.
    tree="$work/missing"
    make_layout_tree 1.2.3 "$tree"
    rm "$tree/$name/bin/svalnir"
    if check_extracted_entries 1.2.3 "$tree" 2>/dev/null; then
        fail "self-test: a missing executable was accepted"
    fi
    # A symbolic link in place of an executable.
    tree="$work/link"
    make_layout_tree 1.2.3 "$tree"
    rm "$tree/Svalnir.app/Contents/MacOS/svalnir"
    ln -s /bin/sh "$tree/Svalnir.app/Contents/MacOS/svalnir"
    if check_extracted_entries 1.2.3 "$tree" 2>/dev/null; then
        fail "self-test: a symbolic link was accepted"
    fi
    echo "package.sh self-test passed" >&2
}

if [ "${1:-}" = "--self-test" ]; then
    [ "$#" -eq 1 ] || fail "usage: scripts/package.sh --self-test"
    self_test
    exit 0
fi

[ "$(uname -s)" = "Darwin" ] || fail "packaging needs macOS"

SIGN_ARTIFACTS=""
if [ "${1:-}" = "--sign-artifacts" ]; then
    [ "$#" -ge 2 ] || fail "--sign-artifacts needs a directory"
    [ -d "$2" ] || fail "--sign-artifacts: '$2' is not a directory"
    SIGN_ARTIFACTS="$(cd "$2" && pwd -P)"
    shift 2
fi
readonly SIGN_ARTIFACTS

if [ -n "$SIGN_ARTIFACTS" ]; then
    command -v jq >/dev/null 2>&1 || fail "'jq' is not installed; see CONTRIBUTING.md#ci-and-releases"
else
    for tool in jq cargo-about; do
        command -v "$tool" >/dev/null 2>&1 || fail "'$tool' is not installed; see CONTRIBUTING.md#ci-and-releases"
    done
fi
check_signing_configuration

if [ -n "$SIGN_ARTIFACTS" ]; then
    version="$(artifact_version "$SIGN_ARTIFACTS")"
    target_dir=""
else
    metadata="$(cargo metadata --no-deps --format-version 1 --locked)"
    version="$(jq -r '[.packages[] | select(.name == "svalnir-cli") | .version] | first // empty' <<<"$metadata")"
    target_dir="$(jq -r '.target_directory // empty' <<<"$metadata")"
    [ -n "$target_dir" ] || fail "cannot read the Cargo target directory"
fi
[ -n "$version" ] || fail "cannot read the workspace version"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "version '$version' is not MAJOR.MINOR.PATCH"

if [ "$#" -gt 0 ] && [ "$1" != "v$version" ]; then
    fail "tag '$1' does not match the workspace version 'v$version'"
fi

epoch="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || true)}"
[[ "$epoch" =~ ^[0-9]+$ ]] || fail "set SOURCE_DATE_EPOCH: the checkout has no commit time"
STAMP="$(date -u -r "$epoch" +%Y%m%d%H%M.%S)"
readonly STAMP

NAME="$(artifact_name "$version")"
readonly NAME
readonly STAGE="$DIST/stage"

readonly ARCHIVE_ROOT="$STAGE/$NAME"
readonly APP="$STAGE/Svalnir.app"

# Sign the staged executables and the bundle: each executable of the
# binaries archive as single code, then the nested executables of the bundle,
# then the bundle. The signature of the bundle seals the nested code,
# Info.plist, and Resources, so no file of the bundle changes after it.
sign_stage() {
    local bin
    for bin in "${BINS[@]}"; do
        sign_code "$ARCHIVE_ROOT/bin/$bin" "$(code_identifier "$bin")" "$bin"
    done
    normalize "$STAGE"
    for bin in "${BINS[@]}"; do
        [ "$bin" = "$BUNDLE_EXECUTABLE" ] ||
            sign_code "$APP/Contents/MacOS/$bin" "$(code_identifier "$bin")" "$bin"
    done
    sign_code "$APP" "$BUNDLE_ID" "$BUNDLE_EXECUTABLE"
    codesign --verify --strict --deep "$APP"
    normalize "$STAGE"
}

if [ -n "$SIGN_ARTIFACTS" ]; then
    dist_real="$(mkdir -p "$DIST" && cd "$DIST" && pwd -P)"
    case "$SIGN_ARTIFACTS/" in
        "$dist_real"/*)
            fail "--sign-artifacts needs a directory outside $DIST, because the script writes $DIST again" ;;
    esac
    echo "==> verify the artifacts of $SIGN_ARTIFACTS" >&2
    [ -f "$SIGN_ARTIFACTS/$NAME-app.zip" ] || fail "$SIGN_ARTIFACTS has no $NAME-app.zip"
    [ -f "$SIGN_ARTIFACTS/SHA256SUMS" ] || fail "$SIGN_ARTIFACTS has no SHA256SUMS"
    (cd "$SIGN_ARTIFACTS" && shasum -a 256 --check --strict SHA256SUMS >/dev/null) ||
        fail "the checksums of $SIGN_ARTIFACTS do not match"
    rm -rf "$DIST"
    mkdir -p "$STAGE"
    echo "==> extract and sign ($SIGNING)" >&2
    tar -xzf "$SIGN_ARTIFACTS/$NAME.tar.gz" -C "$STAGE"
    (cd "$STAGE" && unzip -q "$SIGN_ARTIFACTS/$NAME-app.zip")
    # The exact entries of the contract, before any signature: a file that
    # the build job added gets no Developer ID signature and no ticket.
    check_extracted_entries "$version" "$STAGE" ||
        fail "the archives of $SIGN_ARTIFACTS do not have the layout of scripts/package-layout.sh"
    normalize "$STAGE"
    sign_stage
fi

if [ -n "$SIGN_ARTIFACTS" ]; then
    :
elif [ -n "${SVALNIR_BIN_DIR:-}" ]; then
    rm -rf "$DIST"
    mkdir -p "$STAGE"
    echo "==> use the executables of $SVALNIR_BIN_DIR" >&2
    for bin in "${BINS[@]}"; do
        [ -f "$SVALNIR_BIN_DIR/$bin" ] || fail "SVALNIR_BIN_DIR has no executable '$bin'"
    done
    BIN_SRC="$(cd "$SVALNIR_BIN_DIR" && pwd)"
else
    rm -rf "$DIST"
    mkdir -p "$STAGE"
    echo "==> build $NAME" >&2
    # Replace the paths of this host in the executables: the home directory,
    # the Cargo home, the toolchain, the checkout, and the target directory.
    # rustc uses the last option that matches, so the widest prefix is first.
    # scripts/check-artifacts.sh fails when a path of the build host stays.
    # Cargo splits RUSTFLAGS at each space, so a path with a space needs the
    # encoded form, which has the separator 0x1f.
    readonly SEPARATOR=$'\x1f'
    flags="${CARGO_ENCODED_RUSTFLAGS:-}"
    if [ -z "$flags" ]; then
        for flag in ${RUSTFLAGS:-}; do
            flags="${flags:+$flags$SEPARATOR}$flag"
        done
    fi
    for pair in \
        "$HOME=/home" \
        "${CARGO_HOME:-$HOME/.cargo}=/cargo" \
        "$(rustc --print sysroot)=/toolchain" \
        "$PWD=/svalnir" \
        "$target_dir=/target"; do
        flags="${flags:+$flags$SEPARATOR}--remap-path-prefix=$pair"
    done
    MACOSX_DEPLOYMENT_TARGET="$MIN_MACOS" \
        CARGO_ENCODED_RUSTFLAGS="$flags" \
        cargo build --release --locked --workspace --exclude svalnir-bench --bins --target "$TARGET"
    BIN_SRC="$target_dir/$TARGET/release"
fi

if [ -z "$SIGN_ARTIFACTS" ]; then
    echo "==> third-party notices" >&2
    notices="$STAGE/THIRD_PARTY_LICENSES.txt"
    cargo-about generate --locked --fail --output-file "$notices" packaging/about.hbs

    echo "==> stage and sign ($SIGNING)" >&2
    # The binaries archive: each executable as single code.
    mkdir -p "$ARCHIVE_ROOT/bin"
    for bin in "${BINS[@]}"; do
        cp "$BIN_SRC/$bin" "$ARCHIVE_ROOT/bin/$bin"
    done
    cp LICENSE README.md "$notices" "$ARCHIVE_ROOT/"

    # The app bundle.
    mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
    for bin in "${BINS[@]}"; do
        cp "$BIN_SRC/$bin" "$APP/Contents/MacOS/$bin"
    done
    cp LICENSE "$notices" "$APP/Contents/Resources/"
    for file in "${ICON_FILES[@]}"; do
        cp "packaging/macos/icon-resources/$file" "$APP/Contents/Resources/"
    done
    sed -e "s/@VERSION@/$version/g" \
        -e "s/@BUNDLE_ID@/$BUNDLE_ID/g" \
        -e "s/@MIN_MACOS@/$MIN_MACOS/g" \
        -e "s/@EXECUTABLE@/$BUNDLE_EXECUTABLE/g" \
        packaging/macos/Info.plist.in >"$APP/Contents/Info.plist"
    printf 'APPL????' >"$APP/Contents/PkgInfo"
    plutil -lint "$APP/Contents/Info.plist" >/dev/null
    rm -f "$notices"
    normalize "$STAGE"
    sign_stage
fi

if [ "$NOTARIZE" = "1" ]; then
    echo "==> notarize" >&2
    # A ticket can be stapled to a bundle, not to a single executable. For the
    # executables of the binaries archive, Gatekeeper gets the ticket online.
    zip_tree "$APP" "$STAGE/notary-app.zip"
    notarize "$STAGE/notary-app.zip"
    xcrun stapler staple "$APP"
    xcrun stapler validate "$APP"
    zip_tree "$ARCHIVE_ROOT/bin" "$STAGE/notary-bin.zip"
    notarize "$STAGE/notary-bin.zip"
    rm -f "$STAGE/notary-app.zip" "$STAGE/notary-bin.zip"
    normalize "$STAGE"
fi

echo "==> archive" >&2
archive_entries "$version" >"$STAGE/archive.list"
COPYFILE_DISABLE=1 tar --no-mac-metadata --no-xattrs --format ustar \
    --uid 0 --gid 0 --numeric-owner \
    -cf - -C "$STAGE" -n -T "$STAGE/archive.list" |
    gzip -n -9 >"$DIST/$NAME.tar.gz"
zip_tree "$APP" "$DIST/$NAME-app.zip"

echo "==> checksums" >&2
rm -rf "$STAGE"
(cd "$DIST" && shasum -a 256 -- "$NAME.tar.gz" "$NAME-app.zip" >SHA256SUMS)

echo "==> check" >&2
# With --sign-artifacts, this process can use the signing identity and the
# notary credentials, so the check starts no executable of the build job.
check_options=()
[ -z "$SIGN_ARTIFACTS" ] || check_options=(--no-run)
SVALNIR_SIGNING="$SIGNING" SVALNIR_NOTARIZE="$NOTARIZE" \
    scripts/check-artifacts.sh ${check_options[@]+"${check_options[@]}"} "$DIST"

ls -1 "$DIST"
