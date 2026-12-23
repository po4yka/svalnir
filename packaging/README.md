# Packaging

This directory has the inputs of the macOS release artifacts. `scripts/package.sh` builds the artifacts into `dist/`, and `scripts/check-artifacts.sh` checks them. `scripts/package-layout.sh` is the layout contract in a form that the two scripts read. Keep this file and `scripts/package-layout.sh` the same.

The artifacts are development builds. They are not signed with a Developer ID and are not notarized, and no release gate of [VALIDATION.md](../docs/VALIDATION.md) is verified for them.

## Layout contract

The target is `aarch64-apple-darwin`, and the deployment target is macOS 27.0. The first release supports Apple Silicon only and only the major macOS release that is current at the time of the release (owner decision of 2026-11-30; on 2026-12-01 the owner set the deployment target to macOS 27.0, the current major release), so `aarch64-apple-darwin` is the one target. An executable of the artifacts does not start on an earlier macOS release. The CI and release jobs that make the artifacts run on the GitHub-hosted image `xcode-27` (macOS 27 with Xcode 27), because the `macos-latest` image is macOS 26 and cannot start the executables that the artifact check runs. `scripts/check-artifacts.sh` fails for an executable of another architecture or of another deployment target. `VERSION` is the workspace version in `Cargo.toml`.

`svalnir-VERSION-aarch64-apple-darwin.tar.gz`:

```text
svalnir-VERSION-aarch64-apple-darwin/
├── LICENSE
├── README.md
├── THIRD_PARTY_LICENSES.txt
└── bin/
    ├── svalnir
    ├── svalnir-agent
    ├── svalnir-gui
    └── svalnir-privileged
```

`svalnir-VERSION-aarch64-apple-darwin-app.zip`:

```text
Svalnir.app/
└── Contents/
    ├── Info.plist
    ├── PkgInfo
    ├── MacOS/
    │   ├── svalnir
    │   ├── svalnir-agent
    │   ├── svalnir-gui
    │   └── svalnir-privileged
    ├── Resources/
    │   ├── AppIcon.icns
    │   ├── Assets.car
    │   ├── LICENSE
    │   └── THIRD_PARTY_LICENSES.txt
    └── _CodeSignature/
        └── CodeResources
```

A notarized bundle also has `Contents/CodeResources`, the ticket that `stapler` adds.

`SHA256SUMS` has the SHA-256 sum of the two archives.

The rules of the contract:

- Each artifact has exactly these entries. `scripts/check-artifacts.sh` fails for a missing entry and for an entry that is not in the list.
- The four executables are in one directory. Thus the `svalnir-agent` executable is beside the `svalnir` executable in each artifact, which the service commands of the CLI require.
- No entry is a symbolic link. Each executable is a regular file with the mode 755, and each directory has the mode 755. Each other file has the mode 644.
- `CFBundleExecutable` is `svalnir-gui`. The other three executables are nested code of the bundle.
- `CFBundleShortVersionString` and `CFBundleVersion` are `VERSION`. `LSMinimumSystemVersion` is the deployment target of each executable.
- Each executable has no path of the build host and no environment variable name that starts with `SVALNIR_TEST_`.

## App icon

[AppIcon.icon](macos/AppIcon.icon) is the editable Icon Composer document for the swell icon: a wave whose lip breaks into four cells, on a 1024 px canvas, written by hand as SVG paths and rectangles. The light, dark, and monochrome SVG layers use the same shapes. The bundle uses the name `AppIcon` for both `CFBundleIconName` (the layered icon in `Assets.car`) and `CFBundleIconFile` (the `.icns` file for older systems).

After you edit the icon, regenerate both files in `packaging/macos/icon-resources` from the repository root. Use Xcode 27.3 with the macOS SDK. The path of the document is absolute because `actool` can resolve a relative path from the directory of an earlier run:

```sh
icon_build=$(mktemp -d)
xcrun actool --compile "$icon_build" --platform macosx --target-device mac \
    --minimum-deployment-target 27.0 --app-icon AppIcon \
    --output-partial-info-plist "$icon_build/Info.plist" "$PWD/packaging/macos/AppIcon.icon"
cp "$icon_build/AppIcon.icns" "$icon_build/Assets.car" packaging/macos/icon-resources/
```

Keep both outputs with the document in the same change. Repeated runs of `actool` can give different bytes for `Assets.car`. The release script copies the compiled files before it signs the bundle so that archives remain reproducible.

## Code identifiers and entitlements

| Executable | Identifier | Entitlements file |
| --- | --- | --- |
| `svalnir` | `dev.po4yka.svalnir.cli` | `macos/entitlements/svalnir.entitlements` |
| `svalnir-agent` | `dev.po4yka.svalnir.agent` | `macos/entitlements/svalnir-agent.entitlements` |
| `svalnir-privileged` | `dev.po4yka.svalnir.privileged` | `macos/entitlements/svalnir-privileged.entitlements` |
| `svalnir-gui`, `Svalnir.app` | `dev.po4yka.svalnir` | `macos/entitlements/svalnir-gui.entitlements` |

Each entitlements file is an empty dictionary. No executable needs an exception of the hardened runtime, and no executable uses the App Sandbox. Before you add a key, record the reason in this section. `scripts/check-artifacts.sh` fails when a signed executable has an entitlement.

## Signing

`scripts/package.sh` signs in this order:

1. Each executable of the binaries archive, as single code.
2. Each nested executable in `Svalnir.app/Contents/MacOS`: `svalnir`, `svalnir-agent`, `svalnir-privileged`.
3. `Svalnir.app`. This signature covers `svalnir-gui`, and it seals the nested code, `Info.plist`, and `Resources`. No file of the bundle changes after this step, except for the stapled ticket.

Each signature has the hardened runtime (`--options runtime`) and the entitlements file of the executable.

| `SVALNIR_SIGNING` | Signature |
| --- | --- |
| `adhoc`, the default | Ad hoc, with no timestamp. Gatekeeper blocks the application after a download. |
| `developer-id` | The identity that `SVALNIR_SIGN_IDENTITY` names, with a secure timestamp. The script stops before the build when the variable is empty, or when it does not match exactly one valid `Developer ID Application` identity of the keychain search list. |

For Developer ID builds set `SVALNIR_TEAM_ID` to the expected ten-character team identifier and use the complete certificate name or its full uppercase hash. The signing script rejects a partial match and a duplicate match. The artifact check reads the team, leaf identity, code identifier, hardened runtime, timestamp and entitlements of each executable. Configure `DEVELOPER_ID_TEAM_ID` as a variable in the protected `developer-id` environment. CI checks the ad-hoc artifacts before it imports the certificate. The verification job receives only the expected public team identifier.

`SVALNIR_NOTARIZE=1` sends the application and the executables to the Apple notary service with the keychain profile that `SVALNIR_NOTARY_PROFILE` names, staples the ticket to `Svalnir.app`, and validates it. It needs `developer-id` signing. Before the build, the script asks the notary service for the history of the profile, which needs the network, and stops when the profile is not usable. A ticket cannot be stapled to a single executable, so Gatekeeper gets the ticket of the binaries archive online.

The `developer-id` and notarization steps were not run: the project has no Developer ID. The mode `--sign-artifacts` was not run to its end: only its refusals before a change were run.

`SVALNIR_NOTARY_KEYCHAIN` names the keychain that has the profile, for example a temporary keychain of a CI job; with no value, `notarytool` uses the search list.

### Signed upgrade check

Set `SVALNIR_TEAM_ID` from the release configuration. Run `scripts/check-upgrade.sh INSTALLED.app CANDIDATE.app` on two unpacked, signed applications. The check requires the same Svalnir identity and team, valid bundle signatures and stapled tickets, the expected four code identities, and a higher numeric release version. It starts neither application. It cannot verify the state directory or the installed service. Use the candidate command `svalnir state check-upgrade` for the state check before replacement. See [the upgrade procedure](../docs/ARCHITECTURE.md).

### Signing of existing artifacts

Both the signing and verification steps use Python 3.8 or later in isolated mode. The verifier requires exactly two archives and one checksum file. It snapshots each input before extraction and checks the exact SHA-256 entries against those copies. It permits only the paths, types and modes of the package layout. Each archive can contain up to 512 MiB of compressed data and 1 GiB of expanded data. The ZIP directory limit is 64 KiB. The checksum file limit is 4 KiB. The verifier rejects links, repeated entries and additional paths before it can sign any code.

Owner decisions of 2026-12-02: the binaries archive keeps the four executables, and a second job of the release workflow, in a protected environment that holds the certificate, signs and notarizes the artifacts of the build job.

`scripts/package.sh --sign-artifacts DIR [TAG]` signs the artifacts of an earlier run of the script, which are in `DIR` with their `SHA256SUMS`. The script verifies the checksums, extracts the two archives, signs each executable and the bundle again in the order above with the signature that `SVALNIR_SIGNING` gives (the new signature replaces the ad-hoc signature), notarizes and staples when `SVALNIR_NOTARIZE=1`, and writes the archives, `SHA256SUMS`, and the result of `scripts/check-artifacts.sh --no-run` to `dist/`, as a build does. Before it signs, the extracted tree must have exactly the entries of `archive_entries` and `app_entries` (not stapled), each a regular file or a directory (`check_extracted_entries` in `scripts/package-layout.sh`), so that no file outside the contract gets the Developer ID signature; `scripts/package.sh --self-test` checks that refusal on any host, and the `shell` step of `scripts/check.sh` runs it. The mode starts no executable of the artifacts, because the process can use the signing identity. It takes the version from the names of the archives, runs no `cargo` command and no build script, and refuses `DIR` when it is `dist/`.

The job `sign` of `.github/workflows/release.yml` runs it for a tag, in the environment `developer-id`, with these secrets of the environment:

| Secret | Content |
| --- | --- |
| `DEVELOPER_ID_CERTIFICATE_P12` | The `Developer ID Application` certificate and its private key, as a PKCS #12 file in Base64 |
| `DEVELOPER_ID_CERTIFICATE_PASSWORD` | The password of that file |
| `DEVELOPER_ID_IDENTITY` | The SHA-1 hash or the name of the identity (`SVALNIR_SIGN_IDENTITY`) |
| `NOTARY_API_KEY_P8`, `NOTARY_API_KEY_ID`, `NOTARY_API_ISSUER` | An App Store Connect API key for the notary service: the `.p8` file in Base64, its key ID, and its issuer ID |

The job imports the certificate into a temporary keychain, stores the notary key there as the profile `svalnir-notary`, runs `scripts/package.sh --sign-artifacts`, deletes the keychain, and uploads the result as `release-dist-signed`. The job `check-signed`, with no environment and no secret, runs `scripts/check-artifacts.sh` on the signed artifacts, with their executables; the attestation and the draft release wait for it. The attestation and the draft release then use the signed artifacts. When the environment has no certificate, the job ends with a notice, and the attestation and the draft release use the ad-hoc artifacts of the build job. A manual run of the workflow does not run the job.

## Reproducible content

For one commit, one toolchain, and one build host, two runs of `scripts/package.sh` make the same bytes:

- Each archive entry has the time `SOURCE_DATE_EPOCH`. The default is the committer time of `HEAD`.
- The entries are in the order of `LC_ALL=C sort`, with fixed modes. The tar entries have the owner 0 and the group 0. The gzip header has no name and no time. The zip entries have no extra field.
- The build replaces the path of the home directory, of the Cargo home, of the toolchain, of the checkout, and of the target directory in the executables (`--remap-path-prefix`).
- An ad-hoc signature has no timestamp. A Developer ID signature has one, so a signed artifact is not the same for two runs.

The sameness of the executables for two build hosts is not verified.
