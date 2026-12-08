# SSH PQC Audit

**Current release:** `v0.10.4`  
**Project type:** SSH cryptographic posture assessment  
**Primary output:** One consolidated HTML dashboard and one consolidated JSON report

SSH PQC Audit assesses SSH server-side cryptographic capabilities across an inventory of hosts. It captures live SSH transport evidence, separates server capabilities from scanner/client capabilities, evaluates negotiated cipher strength, identifies post-quantum key-exchange readiness, and produces fleet-wide policy findings.

> This project is an assessment aid, not a formal compliance certification or a substitute for an organization's approved cryptographic baseline.

## Highlights

- Scans from a simple text inventory or repeated `--host` arguments.
- Server-first SSH assessment using live SSH transport negotiation and server KEXINIT proposals.
- Separate reporting of server-advertised algorithms, negotiated algorithms, and local scanner capabilities.
- PQ hybrid KEX detection, including separate ML-KEM and SNTRUP classification.
- Cipher strength categorization using the weaker observed negotiated traffic direction.
- Policy severity assessment independent of cipher strength.
- Optional authenticated remote inventory for OS, `sshd -T`, host-key files, and conventional authorized-key file snapshots.
- One consolidated HTML dashboard and one consolidated JSON report for the fleet.
- Optional CSV output.
- Atomic report replacement to avoid partially written reports and to replace existing files when the output directory is writable.

## Requirements

### Scanner

- Python 3.10 or newer is recommended.
- OpenSSH client (`ssh`) available in `PATH`.
- `ssh-keygen` available when authenticated identity discovery is used.
- Network reachability to the SSH service on each target.

The scanner uses Python's standard library; there is no third-party Python package requirement in the current implementation.

### Targets

- SSH server reachable over TCP.
- For authenticated inventory only: an account permitted to run the requested remote read-only commands.
- For passwordless inventory collection: passwordless `sudo` on the remote host is useful for privileged snapshots.

## Quick start

Create `hosts.txt` with one SSH destination per line:

```text
# user@host or user@address
root@proxy02
sysadmin@smarty67
sysadmin@smarty69
sysadmin@smarty71
root@10.5.39.101
```

DNS should be able to resolve the host names!

Run the fleet assessment:

```bash
python3 ssh-pqc-audit.py --inventory hosts.txt
```

By default, the auditor writes one fleet report pair to the current directory:

```text
ssh-pqc-fleet-v0104.json
ssh-pqc-fleet-v0104.html
```

To put reports in a dedicated directory:

```bash
python3 ssh-pqc-audit.py --inventory hosts.txt --output-dir ./audit-results
```

Open the HTML report in a browser:

```bash
xdg-open ./audit-results/ssh-pqc-fleet-v0104.html
```
## SSH PQC Fleet Audit
[**View SSH PQC Fleet Audit — Version 10.4**](https://paul-aviles.github.io/ssh-pqc-audit/ssh-pqc-fleet-v0104.html)


## Documentation

- [Usage and CLI reference](docs/USAGE.md)
- [Architecture and evidence model](docs/ARCHITECTURE.md)
- [Cryptographic policy and severity model](docs/POLICY.md)
- [Security considerations](docs/SECURITY.md)
- [Contributing and development](CONTRIBUTING.md)
- [Release history](CHANGELOG.md)

## Current scope and limitations

- This release assesses **SSH**, not TLS/SSL. TLS discovery and TLS protocol/cipher assessment are future work and are not included in v0.10.4.
- The protocol distribution chart is an SSH protocol-version chart. It does not represent TLS versions.
- The default assessment is transport-only. It does not authenticate, validate host identity, or execute remote commands.
- Authenticated remote inventory is optional and is a separate phase.
- Remote filesystem and `sshd -T` snapshots are evidence about configuration and files; they do not prove which user key authenticated a particular session.
- PQC readiness is evaluated from the evidence available to the scanner. A classical negotiated session does not prove that a server lacks PQ capability if the client could not offer the relevant algorithm.
- The scanner's local algorithm capabilities are recorded separately and must not be used as a proxy for server capabilities.
- Cipher tiers are documented heuristics, not universal strength guarantees.

## License

No license is included in this repository snapshot. Choose and add a license before redistributing the project. Until then, do not assume that the code is offered under an open-source license.
