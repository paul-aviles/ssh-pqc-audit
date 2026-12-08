# Security considerations

## Intended use

Use this auditor only against systems and networks that you own or are explicitly authorized to assess. The default transport probe performs SSH handshake assessment. It is not intended to exploit vulnerabilities or modify target configuration.

## Read-only behavior

The default scan does not authenticate or execute commands on targets. Authenticated remote inventory is an explicit opt-in through `--collect-inventory`. The bundled remote audit script is designed to collect metadata and configuration/file snapshots rather than change target settings.

Review the remote script before using authenticated inventory in sensitive environments.

## Credentials

- Do not put passwords in inventory files, command-line arguments, shell history, environment variables, or reports.
- `--interactive-auth` delegates prompting to OpenSSH's terminal interaction; the auditor does not intentionally persist the password.
- Private identity files remain on the scanner.
- Protect SSH agent sockets and private-key material according to your organization's policies.

## Host identity and trust

The transport-only probe records handshake evidence but does not validate host identity. Do not interpret a successful transport probe as proof that the peer is the intended server.

The authenticated inventory phase uses normal OpenSSH host-key verification. `--trust-on-first-use` uses a dedicated auditor known-hosts file; it should only be used after independently verifying the target fingerprint through a trusted channel.

## Network impact

The auditor connects to each listed SSH target. Set a sensible inventory size and connection timeout. Avoid aggressive parallelization or repeated scans against production systems.

## Reports

Reports may contain internal hostnames, IP addresses, OS details, SSH configuration, key fingerprints, and policy findings. Store and share them as sensitive infrastructure information. Do not publish fleet reports without review and authorization.

## Limitations

- Transport assessment does not prove that a host is secure or compliant.
- Remote file snapshots do not prove runtime key use.
- External identity backends may not be represented in conventional file snapshots.
- A scanner's algorithm limitations can constrain what it can negotiate; scanner capabilities are recorded separately.
- The current release does not scan TLS/SSL.
