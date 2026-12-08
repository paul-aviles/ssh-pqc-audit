# Cryptographic policy and severity model

## Cipher strength tiers

The implementation's `cipher_strength()` helper assigns a conservative heuristic tier to a negotiated SSH cipher:

| Tier | Current classification |
|---|---|
| High | ChaCha20-Poly1305; AES-192/256 GCM or CTR |
| Medium | AES-128 GCM or CTR |
| Low | CBC-mode and legacy cipher families; `none` |
| Unknown | No observed cipher or an unclassified name |

The host-level tier is based on the weaker of the two negotiated directions when both are observed. If one direction is missing, the report uses the available evidence according to the implementation's fallback behavior.

This tier is not a complete cryptographic risk score. It does not by itself assess KEX strength, MAC choice, host-key signature, key size, implementation vulnerabilities, or operational key management.

## Policy severity

Policy severity is calculated independently from cipher strength. The auditor assigns findings to policy areas such as protocol, cipher, server cipher policy, KEX, and PQC readiness. The host's overall severity is the highest-severity finding observed for that host.

Current policy logic includes findings for:

- SSH-1 and SSH-1.99 compatibility;
- deprecated/broken negotiated ciphers;
- weak ciphers advertised by the server;
- legacy CBC cipher negotiation or advertisement;
- SHA-1-based legacy KEX;
- absence of a recognized PQ hybrid KEX;
- SNTRUP hybrid support without ML-KEM;
- ML-KEM hybrid KEX advertisement.

A PQC migration gap is not the same as evidence that classical cryptography is currently broken. The report describes these as readiness gaps.

## PQC distinctions

- **ML-KEM hybrid KEX:** recognized separately as NIST ML-KEM-based hybrid key establishment.
- **SNTRUP hybrid KEX:** recognized as a post-quantum hybrid construction, but not classified as NIST ML-KEM (FIPS 203).
- **Negotiated PQ KEX:** a session-level result, separate from server-advertised support.
- **PQ signatures:** assessed separately from KEX. Hybrid key establishment does not establish that authentication signatures are post-quantum.

## Interpreting the fleet charts

The charts answer different questions:

1. Cipher strength: how strong is the cipher negotiated in the observed session?
2. SSH protocol: which SSH protocol version did the server banner identify?
3. Policy severity: what is the most severe policy finding for each host?

For example, a host may count as `High` in cipher strength and `High` in policy severity at the same time. This is expected when it uses a strong negotiated cipher but has a separate policy issue, such as no recognized PQ hybrid KEX advertised.

## Baseline customization

The current tiers and severities are implementation defaults. Organizations should compare them with their own approved cryptographic standards, regulatory requirements, and risk appetite before using the output as a compliance decision.
