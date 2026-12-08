# SSH PQC Auditor v0.10.4

## Dashboard chart correction

This release separates two independent measurements that were visually easy to confuse:

- **Negotiated cipher strength**: High / Medium / Low / Unknown, derived from the weaker of the two negotiated SSH traffic-direction ciphers for each host.
- **Policy severity by host**: Critical / High / Medium / Low / Unassessed, derived from the highest-severity policy finding for each host.

A host can therefore have a **High cipher tier** and still have **High or Medium policy severity** for an independent finding (for example, a PQC migration gap or a weak algorithm elsewhere in the server's advertised policy). This is not a contradiction.

The dashboard now displays three separate donut charts:

1. Negotiated cipher strength, with an explicit note that it measures encryption strength only.
2. SSH protocol version distribution.
3. Policy severity distribution, using its own severity colors and counts.

All three charts use the same total-host denominator. The JSON summary's cipher-strength buckets now count across the full report population, placing hosts without an observed cipher in `Unknown`, so the chart buckets sum to `hosts_scanned`.

## Run

```bash
python3 ssh-pqc-audit.py --inventory hosts.txt
```

Default fleet outputs:

- `ssh-pqc-fleet-v0104.json`
- `ssh-pqc-fleet-v0104.html`

Optional output directory:

```bash
python3 ssh-pqc-audit.py --inventory hosts.txt --output-dir ./audit-results
```

The SSH assessment behavior is otherwise unchanged from v0.10.3. This release does not add TLS scanning.
