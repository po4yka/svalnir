# shellcheck shell=bash
# The layout contract of the macOS release artifacts.
#
# scripts/package.sh and scripts/check-artifacts.sh read this file with
# `source`. It defines names only and runs no command. packaging/README.md
# describes the contract; keep the two the same.
#
# The scripts that read this file use the names, so ShellCheck sees no use here.
# shellcheck disable=SC2034

# The Rust target of the artifacts.
readonly TARGET="aarch64-apple-darwin"
# The architecture name that `lipo -archs` prints for TARGET.
readonly MACHO_ARCH="arm64"
# The bundle identifier of Svalnir.app and the prefix of each code identifier.
readonly BUNDLE_ID="dev.po4yka.svalnir"
# The deployment target of each executable and LSMinimumSystemVersion.
readonly MIN_MACOS="27.0"
# The executable that CFBundleExecutable names.
readonly BUNDLE_EXECUTABLE="svalnir-gui"
# Each executable of an artifact. All of them are in one directory, so the
# `svalnir-agent` executable is beside the `svalnir` executable.
readonly BINS=(svalnir svalnir-agent svalnir-privileged svalnir-gui)
# The license files of an artifact.
readonly NOTICE_FILES=(LICENSE THIRD_PARTY_LICENSES.txt)
# The compiled app icon resources that are sealed by the bundle signature.
readonly ICON_FILES=(AppIcon.icns Assets.car)

# Print the code-signing identifier of an executable.
code_identifier() {
    case "$1" in
    svalnir) echo "$BUNDLE_ID.cli" ;;
    svalnir-agent) echo "$BUNDLE_ID.agent" ;;
    svalnir-privileged) echo "$BUNDLE_ID.privileged" ;;
    svalnir-gui) echo "$BUNDLE_ID" ;;
    *) return 1 ;;
    esac
}

# Print the base name of the artifacts of a version.
artifact_name() {
    echo "svalnir-$1-$TARGET"
}

# Print each entry of the binaries archive of a version, in the order of
# `LC_ALL=C sort`. A directory has no trailing slash.
archive_entries() {
    local name bin
    name="$(artifact_name "$1")"
    {
        echo "$name"
        echo "$name/LICENSE"
        echo "$name/README.md"
        echo "$name/THIRD_PARTY_LICENSES.txt"
        echo "$name/bin"
        for bin in "${BINS[@]}"; do
            echo "$name/bin/$bin"
        done
    } | LC_ALL=C sort
}

# Print each entry of the application archive, in the order of
# `LC_ALL=C sort`. A directory has no trailing slash. With the argument
# "stapled", the list has the notarization ticket that `stapler` adds.
app_entries() {
    local bin file
    {
        if [ "${1:-}" = "stapled" ]; then
            echo "Svalnir.app/Contents/CodeResources"
        fi
        echo "Svalnir.app"
        echo "Svalnir.app/Contents"
        echo "Svalnir.app/Contents/Info.plist"
        echo "Svalnir.app/Contents/PkgInfo"
        echo "Svalnir.app/Contents/MacOS"
        for bin in "${BINS[@]}"; do
            echo "Svalnir.app/Contents/MacOS/$bin"
        done
        echo "Svalnir.app/Contents/Resources"
        for file in "${ICON_FILES[@]}"; do
            echo "Svalnir.app/Contents/Resources/$file"
        done
        echo "Svalnir.app/Contents/Resources/LICENSE"
        echo "Svalnir.app/Contents/Resources/THIRD_PARTY_LICENSES.txt"
        echo "Svalnir.app/Contents/_CodeSignature"
        echo "Svalnir.app/Contents/_CodeSignature/CodeResources"
    } | LC_ALL=C sort
}

# Check the tree that the two archives of a version give when they are
# extracted into one directory: check_extracted_entries VERSION DIRECTORY.
# The entries must be exactly the entries of archive_entries and of
# app_entries (the archives of the build job, which are not stapled), and
# each entry must be a regular file or a directory. Print the difference
# and return 1 otherwise. scripts/package.sh --sign-artifacts runs this
# check before it signs, so that no file outside the contract gets a
# Developer ID signature or a notarization.
check_extracted_entries() {
    local expected actual special
    expected="$({
        archive_entries "$1"
        app_entries
    } | LC_ALL=C sort)"
    actual="$(cd "$2" && find . -mindepth 1 | sed 's:^\./::' | LC_ALL=C sort)"
    if [ "$expected" != "$actual" ]; then
        echo "error: the extracted archives differ from the layout contract (< contract, > archives):" >&2
        diff <(echo "$expected") <(echo "$actual") >&2 || true
        return 1
    fi
    special="$(cd "$2" && find . -mindepth 1 ! -type f ! -type d | head -n 3)"
    if [ -n "$special" ]; then
        echo "error: the extracted archives have an entry that is not a regular file or a directory: $special" >&2
        return 1
    fi
}

valid_team() {
    [[ "$1" =~ ^[A-Z0-9]{10}$ ]]
}

signing_hash() {
    local wanted="$1" team="$2" line hash label found=""
    valid_team "$team" || return 1
    while IFS= read -r line; do
        [[ "$line" =~ ^[[:space:]]*[0-9]+\)[[:space:]]+([A-F0-9]{40})[[:space:]]+\"([^\"]+)\"[[:space:]]*$ ]] || continue
        hash="${BASH_REMATCH[1]}"
        label="${BASH_REMATCH[2]}"
        [[ "$label" = "Developer ID Application: "*" ($team)" ]] || continue
        [[ "$wanted" = "$hash" || "$wanted" = "$label" ]] || continue
        [ -z "$found" ] || return 1
        found="$hash"
    done
    [ -n "$found" ] || return 1
    printf '%s\n' "$found"
}

developer_signature() {
    local team="$1" summary="$2" leaf
    valid_team "$team" || return 1
    leaf="$(awk '/^Authority=/{ print; exit }' <<<"$summary")"
    [[ "$leaf" = "Authority=Developer ID Application: "*" ($team)" ]] &&
        grep -Fxq "TeamIdentifier=$team" <<<"$summary" &&
        grep -Eq '^Timestamp=.+' <<<"$summary"
}

verify_code_signature() {
    local file="$1" bin="$2" signing="$3" description entitlements
    codesign --verify --strict "$file" || fail "$file has no valid signature"
    description="$(codesign --display --verbose=4 "$file" 2>&1)" || fail "cannot read the signature of $file"
    grep -Fxq "Identifier=$(code_identifier "$bin")" <<<"$description" ||
        fail "$file has an unexpected code identifier"
    grep -Eq '^CodeDirectory .*flags=[^ ]*runtime' <<<"$description" ||
        fail "$file does not have the hardened runtime"
    case "$signing" in
    adhoc)
        grep -Fxq "Signature=adhoc" <<<"$description" || fail "$file does not have an ad-hoc signature"
        ;;
    developer-id)
        developer_signature "${SVALNIR_TEAM_ID:-}" "$description" ||
            fail "$file needs a timestamped Developer ID Application signature from the configured team"
        ;;
    *) fail "unknown signature type" ;;
    esac
    entitlements="$(codesign --display --entitlements - --xml "$file" 2>/dev/null)" ||
        fail "cannot read the entitlements of $file"
    if grep -Fq '<key>' <<<"$entitlements"; then
        fail "$file has an entitlement"
    fi
}
