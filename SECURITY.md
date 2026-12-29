# Security policy

## Data handling

This program stores incident notes, evidence references, SHA-256 digests, timestamps, and chain metadata in a local JSONL file. It does not store evidence itself, credentials, or encrypted secrets. It does not encrypt the log. Do not put confidential secrets in notes.

The chain detects changes only when the verifier has an authentic expected chain context; an actor able to rewrite the entire file can recompute it. Use operating-system access controls and independent backups. Owner-only file permissions are attempted (0600 files, 0700 created data directories) but platform behavior may vary.

## Reporting

For a security issue in this utility, contact the maintainer privately before public disclosure. Do not include real incident data in reports or tests.
