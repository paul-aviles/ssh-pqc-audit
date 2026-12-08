# Architecture and evidence model

## Processing flow

1. Parse CLI targets and/or the inventory file.
2. Deduplicate destinations while preserving order.
3. Query local OpenSSH client capabilities.
4. Probe each server's SSH transport.
5. Parse live SSH diagnostics for local and peer KEXINIT proposals and negotiated algorithms.
6. Classify server PQ KEX capability, cipher tier, SSH protocol label, and policy findings.
7. Optionally open a separate authenticated SSH session for remote inventory.
8. Aggregate the fleet summary.
9. Write one consolidated JSON report and one consolidated HTML dashboard; optionally write CSV.

## Evidence classes

The auditor intentionally distinguishes evidence types:

| Evidence | Meaning |
|---|---|
| Scanner/client capabilities | Algorithms available to the local OpenSSH client. |
| Server-advertised proposals | Algorithms offered by the server in its live SSH KEXINIT proposal. |
| Negotiated algorithms | Algorithms selected for this scanner-to-server transport session. |
| Authenticated inventory | Remote OS, `sshd -T`, host-key and conventional authorized-key filesystem snapshots collected after authentication. |
| Policy finding | A rule-based interpretation of observed evidence. |

A server-advertised algorithm is not the same as a negotiated algorithm. An algorithm in a remote configuration snapshot is not proof that it was used in the observed session.

## Transport-only default

The default path is deliberately unauthenticated. It does not:

- authenticate as a remote user;
- rely on known-hosts trust for the transport probe;
- execute remote commands;
- collect remote filesystem data.

It does inspect the SSH handshake and peer proposals. This permits server-side transport assessment even when user authentication is unavailable.

## Optional authenticated inventory

`--collect-inventory` enables a separate authenticated phase. The remote script gathers:

- hostname and OS release information;
- kernel version and SSH daemon version;
- selected effective `sshd -T` settings;
- conventional SSH host public-key files and fingerprints;
- conventional `authorized_keys` snapshots where readable;
- whether passwordless `sudo` is available.

These are snapshots of the remote environment. External identity providers, `AuthorizedKeysCommand` backends, directory services, hardware-backed key systems, and other non-file sources may require separate review.

## Fleet data and charts

The JSON report contains a fleet `summary` and a `hosts` array. The HTML dashboard is rendered from the same report population.

The dashboard has independent distributions:

- **Cipher strength:** based on the weaker of the two observed negotiated traffic-direction ciphers for each host.
- **SSH protocol version:** based on the SSH protocol banner.
- **Policy severity:** based on the highest observed policy finding per host.

Each distribution uses the same total-host denominator. Missing cipher or protocol evidence is counted as `Unknown`; missing policy evidence is counted as `UNASSESSED`.

Cipher strength and policy severity are independent dimensions. A host can negotiate a High-tier cipher while still having a High or Medium policy finding for a different reason.

## Output safety

JSON and HTML report writes use temporary files and atomic replacement. The output directory must be writable by the account running the auditor. Running as root and later running as an unprivileged account can leave files or directories that the latter cannot replace; use a consistently owned output directory or adjust its permissions.
