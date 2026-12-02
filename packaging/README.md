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

[AppIcon.icon](macos/AppIcon.icon) is the editable Icon Composer document for the B02 breakwater. [OpenVector](https://github.com/Microck/openvector) 0.1.7 traced the brass gate and its slot. The color and monochrome SVG layers use the same outline. The bundle uses the name `AppIcon` for both `CFBundleIconName` (the layered icon in `Assets.car`) and `CFBundleIconFile` (the `.icns` file for older systems).

After you edit the icon, regenerate both files in `packaging/macos/icon-resources` from the repository root. Use Xcode 27.2 with the macOS SDK:

```sh
icon_build=$(mktemp -d)
xcrun actool --compile "$icon_build" --platform macosx --target-device mac \
    --minimum-deployment-target 27.0 --app-icon AppIcon \
    --output-partial-info-plist "$icon_build/Info.plist" packaging/macos/AppIcon.icon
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

`SVALNIR_NOTARIZE=1` sends the application and the executables to the Apple notary service with the keychain profile that `SVALNIR_NOTARY_PROFILE` names, staples the ticket to `Svalnir.app`, and validates it. It needs `developer-id` signing. Before the build, the script asks the notary service for the history of the profile, which needs the network, and stops when the profile is not usable. A ticket cannot be stapled to a single executable, so Gatekeeper gets the ticket of the binaries archive online.

The `developer-id` and notarization steps were not run: the project has no Developer ID.

Owner decisions of 2026-12-02: the binaries archive keeps the four executables, and a second job of the release workflow, in a protected environment that holds the certificate, signs and notarizes the artifacts of the build job. The workflow does not have that job (`REL-06` of [docs/BACKLOG.md](../docs/BACKLOG.md)).

## Reproducible content

For one commit, one toolchain, and one build host, two runs of `scripts/package.sh` make the same bytes:

- Each archive entry has the time `SOURCE_DATE_EPOCH`. The default is the committer time of `HEAD`.
- The entries are in the order of `LC_ALL=C sort`, with fixed modes. The tar entries have the owner 0 and the group 0. The gzip header has no name and no time. The zip entries have no extra field.
- The build replaces the path of the home directory, of the Cargo home, of the toolchain, of the checkout, and of the target directory in the executables (`--remap-path-prefix`).
- An ad-hoc signature has no timestamp. A Developer ID signature has one, so a signed artifact is not the same for two runs.

The sameness of the executables for two build hosts is not verified.
