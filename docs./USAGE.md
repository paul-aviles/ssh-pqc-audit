# Usage and CLI reference

## Inventory format

The inventory file is UTF-8 text with one SSH destination per line. Blank lines and lines whose first non-whitespace character is `#` are ignored. Duplicate destinations are removed while preserving their first-seen order.

Examples:

```text
root@proxy02
sysadmin@smarty67
root@10.5.39.101
```

The destination uses standard OpenSSH `user@host` syntax. SSH configuration may also influence connection behavior through the local OpenSSH client configuration.

## Basic fleet scan

```bash
python3 ssh-pqc-audit.py --inventory hosts.txt
```

Equivalent explicit targets:

```bash
python3 ssh-pqc-audit.py \
  --host root@proxy02 \
  --host sysadmin@smarty67
```

## Options

| Option | Purpose |
|---|---|
| `--host DEST` | Add a destination. Repeatable. |
| `--inventory FILE` | Read destinations from a text file. |
| `--output-dir DIR` | Directory for default consolidated reports. |
| `--json FILE` | Override the consolidated JSON output path. |
| `--html FILE` | Override the consolidated HTML output path. |
| `--csv FILE` | Also write a fleet CSV table. |
| `--connect-timeout SECONDS` | SSH connection timeout; default is 10 seconds. |
| `--legacy-compat` | Explicitly enable limited legacy KEX/RSA-SHA1 compatibility for older servers. |
| `--connect-address ADDRESS` | Connect to a specified address instead of resolving the destination hostname. |
| `--collect-inventory` | Opt in to a second, authenticated SSH session for remote OS, `sshd -T`, and filesystem snapshots. |
| `--interactive-auth` | Allow OpenSSH to prompt securely for password/keyboard-interactive authentication during authenticated inventory. Requires `--collect-inventory`. |
| `--identity-file FILE` | Add a private identity file for authenticated inventory. Repeatable; requires `--collect-inventory`. |
| `--trust-on-first-use` | Use the auditor's dedicated known-hosts file for the authenticated inventory phase. Requires `--collect-inventory`. |
| `--tofu-known-hosts FILE` | Set the dedicated trust file used with `--trust-on-first-use`. |

Use `python3 ssh-pqc-audit.py --help` for the exact options supported by the checked-out version.

## Authenticated inventory example

The default scan is transport-only. To request the separate authenticated inventory phase:

```bash
python3 ssh-pqc-audit.py \
  --inventory hosts.txt \
  --collect-inventory
```

For an interactive password or keyboard-interactive prompt:

```bash
python3 ssh-pqc-audit.py \
  --inventory hosts.txt \
  --collect-inventory \
  --interactive-auth
```

For a specific private key:

```bash
python3 ssh-pqc-audit.py \
  --inventory hosts.txt \
  --collect-inventory \
  --identity-file ~/.ssh/id_ed25519
```

`--interactive-auth`, `--identity-file`, and `--trust-on-first-use` require `--collect-inventory`. The transport-only assessment does not need SSH user authentication.

## Output behavior

The default report names are version-derived:

```text
ssh-pqc-fleet-v0104.json
ssh-pqc-fleet-v0104.html
```

The outputs are fleet-wide, not one report per host. `--json` and `--html` override the corresponding paths. `--csv` adds a CSV export.

Reports are written atomically. The process still needs write permission to the selected output directory. Atomic replacement does not bypass directory permissions, ACLs, ownership, or filesystem restrictions.

## Exit status

- `0`: transport assessment completed for every requested target.
- `2`: at least one target did not complete the primary transport assessment.

Authenticated inventory failures are represented separately from transport assessment status. Review the JSON/HTML evidence rather than relying only on the process exit code.
