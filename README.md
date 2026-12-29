# Personal Security Vault

A local incident notebook for concise incident notes, evidence references, and SHA-256 hashes. Python 3.10+, standard library only.

## Safety model

The vault stores text metadata, file references, and hashes only. It does **not** copy evidence, encrypt data, or store credentials. It does not implement custom cryptography. The JSON Lines event log is append-only at the application level and links records with SHA-256 hashes so accidental edits, omissions, and reordering can be detected. A hash chain is not a signature or protection against an attacker who can rewrite the whole log. Protect your device and keep separate backups. Files are created with owner-only permissions where supported; verify permissions on your platform.

Do not enter passwords, API keys, session tokens, recovery codes, or other secrets in notes or labels. Keep evidence paths generic and avoid sensitive filenames.

## Use

From this directory: `python -m unittest discover -s tests -v`. To run without installing, set `PYTHONPATH=src`.

```sh
PYTHONPATH=src python -m security_vault add --note "Reviewed suspicious sign-in" --evidence-ref "case-folder/item-01" --evidence-hash <64-hex-sha256>
PYTHONPATH=src python -m security_vault verify
PYTHONPATH=src python -m security_vault export --output incident-report.md
```

The default log is `~/.personal-security-vault/events.jsonl`; use `--log PATH` for a different location. Export redacts evidence paths and hashes by default, and includes only dates and notes. Review exported text before sharing.

## Commands

`add` appends an event; `verify` validates sequence and chain; `export` writes a redacted Markdown report. Use `--help` for options. This utility is a personal recordkeeping aid, not an incident-response or forensic certification tool.
