# Evidence files of host runs

This directory has the evidence files of the host runs of [VALIDATION.md](../VALIDATION.md#14-host-validation-records) section 14: one directory for each run, `docs/evidence/RUN/`, with its command records, logs, JSON results, and screenshots. Section 12 of [VALIDATION.md](../VALIDATION.md#12-evidence-record-and-triage) owns the rules of this directory. The evidence files of runs 1 to 5 are not here.

## Add a file

Add each file with `scripts/evidence.sh`, not with a copy:

```sh
scripts/evidence.sh add run-6 step01-status.json step01-status.err
scripts/evidence.sh add run-6 --approve-image screenshot-overview.png
```

The script copies each file into `docs/evidence/RUN/` and, in each text file, replaces the home directory with `~`, the user name with `<user>`, the full name with `<user-name>`, the host names with `<host>`, and the hardware UUID, the serial number, and the provisioning UDID with `<hardware-uuid>`, `<serial>`, and `<udid>`. `--value TEXT=TOKEN` replaces one more value. The script stops when a value stays in the copy. It cannot examine an image, so it adds an image only with `--approve-image`, after you examined the image for personal data, and it records the name, the SHA-256, and the date in `approved-images.txt` of the run.

## Limits

`scripts/check.sh evidence` fails for a run directory above 20 MiB and for a text file with a path of a home directory. Keep large outputs out: give the command and a short part of the output instead, and say so in the record.
