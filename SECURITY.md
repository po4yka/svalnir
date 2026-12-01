# Security policy

Svalnir deletes files, moves files to the Trash, and stops processes on the host of a user. A defect in these paths can cause a loss of data. Report a vulnerability privately, as this document tells you.

## Supported versions

Svalnir has no release yet. A report applies to the `main` branch. Give the revision (`git rev-parse HEAD`) or the artifact that you tested.

## Report a vulnerability

Use the private vulnerability reporting of GitHub for this repository:

1. Open the [Security tab of the repository](https://github.com/po4yka/svalnir/security).
2. Select **Report a vulnerability**.
3. Write the report with the facts of the next section.

Do not open a public issue, a pull request, or a discussion with the details of a vulnerability. Private reporting is on for this repository. If the **Report a vulnerability** button is not there, open a public issue that asks for a security contact, with no details, no reproducer, and no private data. GitHub describes the private reporting in its [guidance][private-reporting].

The project has no security email address, no response deadline, and no bounty program.

## Facts that a report needs

- The revision or the artifact, and how you built or installed it: a debug build, a release build, the binaries archive, or `Svalnir.app`.
- The macOS version, the architecture, and the file system (for example APFS on the start-up volume).
- The component: `svalnir`, `svalnir-agent`, `svalnir-gui`, `svalnir-privileged`, or `svalnir mcp`.
- The steps that cause the defect, with disposable data only: a temporary directory, a disposable child process, or a test account.
- What Svalnir must do, and what it did. For a file: which file it deleted, moved, or changed, and whether a plan had that file as a target. For a process: which process it signaled, and whether a plan had that process as a target.
- The output of the commands, for example `svalnir operations show OPERATION_ID --json` and `svalnir doctor --json`. Remove the private data that the text does not need, and say what you removed.
- The effect: the data or the processes that an attacker or a defect can reach, and the rights that it needs, for example the same user, a different local user, or a process that the user does not trust.

Do not test a suspected vulnerability on the data of a different person, or on a system that you have no permission to test.

## Classes of vulnerabilities

The project wants reports for these classes. [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) has the threats (`T-01` to `T-15`) and the required controls.

| Class | Examples | Threats |
| --- | --- | --- |
| A deletion, a Trash transfer, or a signal that no approved plan has | A file removal or a signal with no sealed plan in the journal, with no approval of the user, or with no admission of the coordinator; an automatic action under a rule in the lifecycle state `proposed` | `T-02`, `T-03`, `T-06` |
| A path replacement | A symbolic link, a hard link, a moved directory, or a mount point that makes a removal or a Trash transfer leave its approved root | `T-04`, `T-11` |
| A bypass of a protection | A removal of a location in the catalog of protected file locations or of a path of `[protections]`; a stop of a process in the catalog of hard protections; a removal of a unit that a process uses or that holds a Git repository | `T-05`, `T-06` |
| A caller that the helper does not verify | A request to `svalnir-privileged` that the helper accepts from a peer with a different code identity, user, or login session | `T-01`, `T-09` |
| A cross-user action or disclosure | An action on the files or the processes of a different user, or a record, a log, or a report that shows the data of a different user | `T-12`, `T-13` |
| A request of a coding agent that goes past its limits | An `apply` of `svalnir mcp` with no digest, with a `permanent` plan, or with `allow_changes = false` | `T-02` |
| An unsafe service installation | `agent install` registers a program or writes a definition that a different user or a process that the user does not trust can change | `T-15` |

A report about a different class is also welcome. A wrong measurement, a slow scan, or a view that does not agree with `DESIGN.md` is a usual bug: report it as a public issue, as [CONTRIBUTING.md](CONTRIBUTING.md#bug-reports) tells you.

[private-reporting]: https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately
