#!/usr/bin/env python3
"""
SSH PQC Auditor v0.10.4 — fleet-wide SSH cryptographic posture auditor.

Examples:
  python3 ssh-pqc-audit-v0.10.2.py --inventory hosts.txt
  python3 ssh-pqc-audit-v0.10.2.py --inventory hosts.txt --collect-inventory --interactive-auth

Server-first assessment: the default mode is an unauthenticated SSH transport
probe. It captures the server KEXINIT KEX list without host-key trust checks,
fingerprinting, credential attempts, or remote commands. Host-key algorithms are
not used in the PQ KEX score; SSH necessarily negotiates a host-auth algorithm as
part of its protocol, but this auditor does not validate host identity in transport-only mode. Authenticated remote inventory is opt-in via
--collect-inventory. Local scanner capabilities are measured separately. This is an
audit/readiness aid, not a compliance certification.
"""
from __future__ import annotations
import argparse, csv, html, json, re, subprocess, sys, socket, shlex, tempfile, os
from datetime import datetime, timezone
from pathlib import Path

VERSION = "0.10.4"

REMOTE_AUDIT = r"""
#!/usr/bin/env bash
set +e
section() { printf '\n__SECTION_%s__\n' "$1"; }
have_sudo=no
if command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then have_sudo=yes; fi
priv() { if [ "$have_sudo" = yes ]; then sudo -n "$@"; else "$@"; fi; }

section META
printf 'hostname='; hostname -f 2>/dev/null || hostname
printf 'os='; . /etc/os-release 2>/dev/null
printf '%s %s\n' "${PRETTY_NAME:-unknown}" "${VERSION_ID:-}"
printf 'kernel='; uname -r
printf 'sshd_version='; (sshd -V 2>&1 || /usr/sbin/sshd -V 2>&1) | head -1
printf 'passwordless_sudo=%s\n' "$have_sudo"
printf 'inventory_evidence_scope=REMOTE_FILESYSTEM_AND_SSHD_T_SNAPSHOT_NOT_PROOF_OF_SESSION_KEY_USE\n'

section SSHD_CONFIG
if command -v sshd >/dev/null 2>&1; then
  priv sshd -T 2>&1 | grep -Ei '^(hostkey |hostcertificate |hostkeyalgorithms |pubkeyacceptedalgorithms |casignaturealgorithms |kexalgorithms |ciphers |authorizedkeysfile |authorizedkeyscommand |trustedusercakeys |authorizedprincipalsfile )'
else echo 'ERROR: sshd executable not found'; fi

section HOST_KEYS
for f in /etc/ssh/ssh_host_*_key.pub /etc/ssh/ssh_host_*_key-cert.pub; do
  [ -f "$f" ] || continue
  detail=$(priv ssh-keygen -lf "$f" 2>&1 | head -1)
  bits=$(printf '%s\n' "$detail" | awk '{print $1}')
  fingerprint=$(printf '%s\n' "$detail" | awk '{print $2}')
  keytype=$(printf '%s\n' "$detail" | sed -n 's/.*(\([^)]*\)).*/\1/p')
  case "$f" in *-cert.pub) cert=yes ;; *) cert=no ;; esac
  printf 'HOSTKEY\t%s\t%s\t%s\t%s\t%s\n' "$f" "${keytype:-UNKNOWN}" "${bits:-}" "${fingerprint:-}" "$cert"
done

section USER_KEYS
if [ "$have_sudo" = yes ]; then
  sudo -n find /home /root /etc/ssh -type f \( -name authorized_keys -o -name authorized_keys2 \) -print 2>/dev/null
else
  find /home /root /etc/ssh -type f \( -name authorized_keys -o -name authorized_keys2 \) -print 2>/dev/null
fi |
while IFS= read -r f; do
  owner=$(stat -c '%U' "$f" 2>/dev/null)
  if [ "$have_sudo" = yes ]; then contents=$(sudo -n cat "$f" 2>/dev/null); else contents=$(cat "$f" 2>/dev/null); fi
  [ -n "$contents" ] || continue
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    case "$line" in \#*) continue ;; esac
    keypair=$(printf '%s\\n' "$line" | awk '{for(i=1;i<NF;i++) if ($i ~ /^(ssh-rsa|ssh-ed25519|ssh-ed25519-cert-v01@openssh.com|ssh-rsa-cert-v01@openssh.com|ecdsa-sha2-|sk-ssh-ed25519@openssh.com|sk-ecdsa-sha2-)/) {print $i, $(i+1); exit}}')
    keytype=$(printf '%s\\n' "$keypair" | awk '{print $1}')
    keyblob=$(printf '%s\\n' "$keypair" | awk '{print $2}')
    [ -n "$keytype" ] && [ -n "$keyblob" ] || continue
    detail=$(printf '%s %s\\n' "$keytype" "$keyblob" | ssh-keygen -lf /dev/stdin 2>/dev/null | head -1)
    bits=$(printf '%s\n' "$detail" | awk '{print $1}')
    fp=$(printf '%s\n' "$detail" | awk '{print $2}')
    cert=no; case "$keytype" in *-cert-*) cert=yes ;; esac
    ca=no; case "$line" in *cert-authority*) ca=yes ;; esac
    printf 'USERKEY\t%s\t%s\t%s\t%s\t%s\t%s\n' "$owner" "$f" "$keytype" "${bits:-}" "${fp:-}" "$cert/$ca"
  done <<EOF_KEYS
$contents
EOF_KEYS
done

"""

def run(cmd, input_text=None, timeout=30, env=None):
    return subprocess.run(cmd, input=input_text, text=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=timeout, check=False, env=env)

def local_capabilities():
    out = {"kex": [], "sig": []}
    for kind, flag in (("kex", "kex"), ("sig", "key-sig")):
        try:
            p = run(["ssh", "-Q", flag], timeout=8)
            out[kind] = [x.strip() for x in p.stdout.splitlines() if x.strip()]
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass
    return out

def parse_remote(text):
    sections, current = {}, "UNSECTIONED"
    for line in text.splitlines():
        m = re.fullmatch(r"__SECTION_([A-Z_]+)__", line.strip())
        if m:
            current = m.group(1); sections.setdefault(current, [])
        else:
            sections.setdefault(current, []).append(line.rstrip())
    meta = {}
    for line in sections.get("META", []):
        if "=" in line:
            k, v = line.split("=", 1); meta[k.strip()] = v.strip()
    config_lines = [x.strip() for x in sections.get("SSHD_CONFIG", []) if x.strip()]
    config = {}
    for line in config_lines:
        parts = line.split(None, 1)
        if len(parts) == 2 and not line.startswith("ERROR:"): config[parts[0].lower()] = parts[1]
    host_keys, user_keys = [], []
    for line in sections.get("HOST_KEYS", []):
        if line.startswith("HOSTKEY\t"):
            p = line.split("\t")
            if len(p) >= 6:
                host_keys.append({"path":p[1],"type":p[2],"bits":p[3],"fingerprint":p[4],"certificate":p[5]=="yes"})
    for line in sections.get("USER_KEYS", []):
        if line.startswith("USERKEY\t"):
            p = line.split("\t")
            if len(p) >= 7:
                ca = p[6].split("/",1)
                user_keys.append({"account":p[1],"path":p[2],"type":p[3],"bits":p[4],
                                  "fingerprint":p[5],"certificate":ca[0]=="yes",
                                  "ca_key":len(ca)>1 and ca[1]=="yes"})
    return {"meta":meta,"config":config,"host_keys":host_keys,"user_keys":user_keys}

def family(name):
    n=name.lower()
    # Check PQ signature names before the generic DSA substring test.
    if "ml-dsa" in n or "mldsa" in n or "slh-dsa" in n: return "POST_QUANTUM_SIGNATURE"
    if "rsa" in n: return "RSA"
    if "ecdsa" in n or "nistp" in n: return "ECDSA"
    if "ed25519" in n: return "ED25519"
    if "dsa" in n: return "DSA"
    return "OTHER"

def comma(value):
    return [x.strip() for x in value.split(",") if x.strip()]

def parse_kex_proposals(log):
    """Parse the local and peer KEXINIT proposals from OpenSSH -vvv diagnostics."""
    proposals = {"client": {}, "server": {}}
    section = None
    key_map = {
        "KEX algorithms": "kex", "host key algorithms": "host_key_algorithms",
        "ciphers ctos": "ciphers_ctos", "ciphers stoc": "ciphers_stoc",
        "MACs ctos": "macs_ctos", "MACs stoc": "macs_stoc",
        "compression ctos": "compression_ctos", "compression stoc": "compression_stoc",
    }
    for line in (log or "").splitlines():
        low = line.lower()
        if "local client kexinit proposal" in low:
            section = "client"
            continue
        if "peer server kexinit proposal" in low:
            section = "server"
            continue
        m = re.search(r"debug\d+:\s*([^:]+):\s*(.*)$", line, re.I)
        if not m:
            continue
        label = m.group(1).strip()
        value = m.group(2).strip()
        canonical = next((v for k, v in key_map.items() if k.lower() == label.lower()), None)
        if not canonical:
            continue
        if section is None:
            # Fallback for OpenSSH builds which omit the proposal section banners.
            if canonical == "kex":
                count = sum("kex" in x for x in proposals.values())
                section = "client" if count == 0 else "server"
            else:
                section = "client" if not proposals["client"] else "server"
        proposals[section][canonical] = [x for x in value.split(",") if x]
    return proposals

def parse_live(log, rc):
    def last(pattern, default):
        vals=re.findall(pattern,log,re.I)
        return vals[-1] if vals else default
    kex=last(r"kex: algorithm: ([^\s]+)","NOT_OBSERVED")
    hostalg=last(r"kex: host key algorithm: ([^\s]+)","NOT_OBSERVED")
    cipher_s2c=last(r"kex: server->client cipher: ([^\s]+)","NOT_OBSERVED")
    cipher_c2s=last(r"kex: client->server cipher: ([^\s]+)","NOT_OBSERVED")
    mac_s2c=last(r"kex: server->client MAC: ([^\s]+)","NOT_OBSERVED")
    mac_c2s=last(r"kex: client->server MAC: ([^\s]+)","NOT_OBSERVED")
    cipher = cipher_s2c if cipher_s2c != "NOT_OBSERVED" else cipher_c2s
    mac = mac_s2c if mac_s2c != "NOT_OBSERVED" else mac_c2s
    proto_match = re.findall(r"Remote protocol version\s+([0-9.]+)(?:,\s*remote software version\s+([^\s]+))?", log, re.I)
    proto_version = proto_match[-1][0] if proto_match else "NOT_OBSERVED"
    server_software = proto_match[-1][1] if proto_match and len(proto_match[-1]) > 1 and proto_match[-1][1] else "NOT_OBSERVED"
    sig_ext = re.findall(r"server-sig-algs=<([^>]+)>", log, re.I)
    server_sig_algs = [x.strip() for x in sig_ext[-1].split(",") if x.strip()] if sig_ext else []
    authsig=last(r"signing using ([A-Za-z0-9@._+-]+)","NOT_OBSERVED")
    auth_method=last(r'Authenticated to .*? using "([A-Za-z0-9_-]+)"',"NOT_OBSERVED").lower()
    host_cert=bool(re.search(r"Server host certificate:",log,re.I))
    user_cert=bool(re.search(r"Offering public key:.*(?:CERT|certificate)",log,re.I))
    offered = re.findall(r"Offering public key:.*?(SHA256:[A-Za-z0-9+/=]+)", log, re.I)
    accepted = bool(re.search(r"Server accepts key:", log, re.I))
    pubkey_success = bool(re.search(r'Authenticated to .* using "publickey"', log, re.I) or
                          re.search(r"Authentication succeeded \(publickey\)", log, re.I))
    proposals = parse_kex_proposals(log)
    client = proposals["client"]
    server = proposals["server"]
    return {"negotiated_kex":kex,"negotiated_hostkey_algorithm":hostalg,
            "negotiated_cipher":cipher,"negotiated_cipher_server_to_client":cipher_s2c,
            "negotiated_cipher_client_to_server":cipher_c2s,
            "negotiated_mac":mac,"negotiated_mac_server_to_client":mac_s2c,
            "negotiated_mac_client_to_server":mac_c2s,
            "server_protocol_version":proto_version,
            "server_software_version_banner":server_software,
            "user_auth_signature":authsig,
            "authenticated_method":auth_method,
            "client_kex_proposal":client.get("kex",[]),
            "server_kex_proposal":server.get("kex",[]),
            "client_hostkey_proposal":client.get("host_key_algorithms",[]),
            "server_hostkey_proposal":server.get("host_key_algorithms",[]),
            "client_ciphers_client_to_server":client.get("ciphers_ctos",[]),
            "client_ciphers_server_to_client":client.get("ciphers_stoc",[]),
            "server_ciphers_client_to_server":server.get("ciphers_ctos",[]),
            "server_ciphers_server_to_client":server.get("ciphers_stoc",[]),
            "client_macs_client_to_server":client.get("macs_ctos",[]),
            "client_macs_server_to_client":client.get("macs_stoc",[]),
            "server_macs_client_to_server":server.get("macs_ctos",[]),
            "server_macs_server_to_client":server.get("macs_stoc",[]),
            "client_compression_client_to_server":client.get("compression_ctos",[]),
            "client_compression_server_to_client":client.get("compression_stoc",[]),
            "server_compression_client_to_server":server.get("compression_ctos",[]),
            "server_compression_server_to_client":server.get("compression_stoc",[]),
            "server_advertised_signature_algorithms":server_sig_algs,
            "server_host_certificate_presented":host_cert,
            "client_user_certificate_offered":user_cert,
            "offered_user_key_fingerprints":offered,
            "user_key_accepted":accepted,
            "publickey_authentication_succeeded":pubkey_success,
            "auth_test_result":"REMOTE_AUDIT_COMMAND_SUCCEEDED" if rc==0 else f"SSH_EXIT_{rc}"}

def cipher_strength(name):
    """Conservative strength tier for the negotiated SSH transport cipher."""
    n=(name or "").lower()
    if not n or n == "not_observed":
        return "Unknown"
    if n == "none":
        return "Low"
    if any(x in n for x in ("chacha20-poly1305", "aes256-gcm", "aes256-ctr", "aes192-gcm", "aes192-ctr")):
        return "High"
    if any(x in n for x in ("aes128-gcm", "aes128-ctr")):
        return "Medium"
    if any(x in n for x in ("-cbc", "3des", "arcfour", "blowfish", "cast128", "des-cbc", "none")):
        return "Low"
    return "Unknown"


def protocol_label(version):
    v=str(version or "NOT_OBSERVED").strip()
    if v in ("", "NOT_OBSERVED", "None"):
        return "Unknown"
    if v.startswith("1.99"):
        return "SSH-1.99 compatibility"
    if v.startswith("1."):
        return "SSH-1"
    if v.startswith("2."):
        return "SSH-2"
    return "Unknown"


def cipher_is_critical(name):
    n=(name or "").lower()
    return any(x in n for x in ("arcfour", "rc4", "3des", "blowfish", "cast128", "des-cbc", "none"))


def assess_policy(r):
    """Policy posture is explicit: cryptographic weakness vs PQ migration gap."""
    findings=[]
    def add(severity, area, title, detail):
        findings.append({"severity":severity,"area":area,"title":title,"detail":detail})
    proto=protocol_label(r.get("server_protocol_version"))
    if proto == "SSH-1":
        add("CRITICAL","Protocol","SSH-1 protocol detected","SSH-1 is obsolete and should be disabled.")
    elif proto == "SSH-1.99 compatibility":
        add("HIGH","Protocol","SSH-1 compatibility mode advertised","SSH-1.99 indicates legacy SSH-1 compatibility; verify and disable legacy protocol support.")

    ciphers=[r.get("negotiated_cipher_client_to_server"),r.get("negotiated_cipher_server_to_client")]
    ciphers=[x for x in ciphers if x and x != "NOT_OBSERVED"]
    server_ciphers=list(dict.fromkeys((r.get("server_ciphers_client_to_server") or []) + (r.get("server_ciphers_server_to_client") or [])))
    if any(cipher_is_critical(x) for x in ciphers):
        add("CRITICAL","Cipher","Deprecated/broken cipher negotiated",", ".join(x for x in ciphers if cipher_is_critical(x)))
    elif any("-cbc" in x.lower() for x in ciphers):
        add("HIGH","Cipher","Legacy CBC cipher negotiated",", ".join(x for x in ciphers if "-cbc" in x.lower()))
    weak_advertised=[x for x in server_ciphers if cipher_is_critical(x)]
    cbc_advertised=[x for x in server_ciphers if "-cbc" in x.lower()]
    if weak_advertised:
        add("CRITICAL","Server cipher policy","Server advertises deprecated/broken ciphers",", ".join(weak_advertised))
    elif cbc_advertised:
        add("HIGH","Server cipher policy","Server advertises legacy CBC ciphers",", ".join(cbc_advertised))

    kexs=r.get("server_kex_proposal",[]) or []
    has_mlkem=any("mlkem" in x.lower() for x in kexs)
    has_sntrup=any("sntrup" in x.lower() for x in kexs)
    legacy_kex=[x for x in kexs if any(t in x.lower() for t in ("group1-sha1","group14-sha1","group-exchange-sha1"))]
    if legacy_kex:
        add("CRITICAL","KEX","SHA-1-based legacy key exchange advertised",", ".join(legacy_kex))
    elif r.get("server_kex_proposal"):
        if has_mlkem:
            add("LOW","PQC readiness","ML-KEM hybrid KEX advertised","Server advertises an ML-KEM hybrid KEX; negotiated use is reported separately.")
        elif has_sntrup:
            add("MEDIUM","PQC readiness","SNTRUP hybrid only; ML-KEM not advertised","SNTRUP is a post-quantum hybrid, but it is not NIST ML-KEM (FIPS 203).")
        else:
            add("HIGH","PQC readiness","No recognized PQ hybrid KEX advertised","Classical KEX was advertised. This is a post-quantum migration gap, not proof that the classical algorithms are currently broken.")

    macs=[r.get("negotiated_mac_client_to_server"),r.get("negotiated_mac_server_to_client")]
    macs=[x for x in macs if x and x not in ("NOT_OBSERVED","implicit","<implicit>")]
    weak_macs=[x for x in macs if any(t in x.lower() for t in ("md5","sha1"))]
    if weak_macs:
        add("HIGH","MAC","Legacy SHA-1/MD5 MAC negotiated",", ".join(weak_macs))
    if r.get("negotiated_hostkey_algorithm") == "ssh-rsa":
        add("CRITICAL","Host authentication","RSA/SHA-1 host signature negotiated","The negotiated ssh-rsa host signature uses SHA-1.")

    ranks={"LOW":1,"MEDIUM":2,"HIGH":3,"CRITICAL":4}
    overall=max((x["severity"] for x in findings),key=lambda x:ranks[x],default="LOW")
    if not r.get("transport_status") or r.get("transport_status")=="INCOMPLETE":
        overall="UNASSESSED"
    return findings,overall


def classify(r, local):
    """Classify only from live protocol evidence; config/filesystem inventory is supplemental."""
    kex = r.get("negotiated_kex", "NOT_OBSERVED")
    kex_l = kex.lower()
    host_alg = r.get("negotiated_hostkey_algorithm", "NOT_OBSERVED")
    user_sig = r.get("user_auth_signature", "NOT_OBSERVED")
    # Server-side capability is derived from the server's live KEXINIT proposal.
    # Client capabilities are recorded separately and never used to infer what
    # the server supports. sshd -T is retained as a separate configuration snapshot.
    server_kex = set(r.get("server_kex_proposal", []))
    client_kex = set(r.get("client_kex_proposal", []))
    server_host_algs = set(r.get("server_hostkey_proposal", []))
    client_local_kex = set(r.get("local_client_supported_kex", []))
    server_configured_kex = set(comma(r.get("sshd_config", {}).get("kexalgorithms", "")))
    server_pq_kex = sorted(x for x in server_kex if ("mlkem" in x.lower() or "sntrup" in x.lower()))
    server_mlkem_kex = sorted(x for x in server_kex if "mlkem" in x.lower())
    server_sntrup_kex = sorted(x for x in server_kex if "sntrup" in x.lower())
    configured_pq_kex = sorted(x for x in server_configured_kex if ("mlkem" in x.lower() or "sntrup" in x.lower()))
    client_mlkem_local = sorted(x for x in client_local_kex if "mlkem" in x.lower())
    client_sntrup_local = sorted(x for x in client_local_kex if "sntrup" in x.lower())
    client_mlkem_proposed = sorted(x for x in client_kex if "mlkem" in x.lower())
    common_kex = sorted(server_kex & client_kex)
    if kex not in ("NOT_OBSERVED", "TIMEOUT", "") and kex not in common_kex:
        # The negotiated algorithm is definitive compatibility evidence even if
        # a particular OpenSSH version's DEBUG output omitted a proposal line.
        common_kex.append(kex)
        common_kex.sort()

    # KEX negotiation is a protocol observation, not a host-identity trust decision.
    # Do not require a trusted/presented host-key fingerprint to credit negotiated KEX.
    handshake_observed = bool(kex not in ("NOT_OBSERVED", "TIMEOUT", ""))
    server_kex_proposal_observed = bool(server_kex)
    server_hostkey_proposal_observed = bool(server_host_algs)
    server_kexinit_observed = server_kex_proposal_observed or server_hostkey_proposal_observed
    transport = {
        "handshake_observed": handshake_observed,
        "server_kexinit_proposal_observed": server_kexinit_observed,
        "server_kex_proposal_observed": server_kex_proposal_observed,
        "server_hostkey_proposal_observed": server_hostkey_proposal_observed,
        "negotiated_kex": kex,
        "negotiated_host_key_algorithm": host_alg,
        "negotiated_cipher": r.get("negotiated_cipher", "NOT_OBSERVED"),
        "negotiated_cipher_client_to_server": r.get("negotiated_cipher_client_to_server", "NOT_OBSERVED"),
        "negotiated_cipher_server_to_client": r.get("negotiated_cipher_server_to_client", "NOT_OBSERVED"),
        "negotiated_mac": r.get("negotiated_mac", "NOT_OBSERVED"),
        "negotiated_mac_client_to_server": r.get("negotiated_mac_client_to_server", "NOT_OBSERVED"),
        "negotiated_mac_server_to_client": r.get("negotiated_mac_server_to_client", "NOT_OBSERVED"),
        "server_protocol_version": r.get("server_protocol_version", "NOT_OBSERVED"),
        "server_software_version_banner": r.get("server_software_version_banner", "NOT_OBSERVED"),
        "server_ciphers_client_to_server": r.get("server_ciphers_client_to_server", []),
        "server_ciphers_server_to_client": r.get("server_ciphers_server_to_client", []),
        "server_macs_client_to_server": r.get("server_macs_client_to_server", []),
        "server_macs_server_to_client": r.get("server_macs_server_to_client", []),
        "server_compression_client_to_server": r.get("server_compression_client_to_server", []),
        "server_compression_server_to_client": r.get("server_compression_server_to_client", []),
        "server_advertised_signature_algorithms": r.get("server_advertised_signature_algorithms", []),
        "presented_host_key_fingerprint": r.get("presented_host_key_fingerprint", ""),
        "server_advertised_kex": sorted(server_kex),
        "client_advertised_kex": sorted(client_kex),
        "server_advertised_pq_hybrid_kex": server_pq_kex,
        "server_advertised_mlkem_kex": server_mlkem_kex,
        "server_advertised_sntrup_kex": server_sntrup_kex,
        "client_advertised_mlkem_kex": client_mlkem_proposed,
        "server_advertised_host_key_algorithms": sorted(server_host_algs),
        "common_kex_algorithms": common_kex,
        "evidence_source": "LIVE_SSH_KEXINIT_PROPOSALS" if server_kexinit_observed else "NO_SERVER_KEXINIT_EVIDENCE",
    }

    # Hybrid KEX is credited only when it was actually negotiated. A server
    # proposal alone is a capability observation, not a negotiated session.
    hybrid = ("mlkem" in kex_l or "sntrup" in kex_l) and handshake_observed
    if "mlkem" in kex_l and handshake_observed:
        kem = "ML_KEM_HYBRID_NEGOTIATED_PARAMETER_SET_REQUIRES_ALGORITHM_NAME_REVIEW"
    elif "sntrup" in kex_l and handshake_observed:
        kem = "SNTRUP_HYBRID_NEGOTIATED_NOT_NIST_FIPS203_MLKEM"
    elif not handshake_observed:
        kem = "NOT_VERIFIED_NO_COMPLETE_HANDSHAKE"
    else:
        kem = "NO_PQ_KEM_HYBRID_NEGOTIATED"

    pq_sig_names = sorted(x for x in server_host_algs
                          if family(x) == "POST_QUANTUM_SIGNATURE")
    pq_host_sig_observed = family(host_alg) == "POST_QUANTUM_SIGNATURE"
    pq_user_sig_observed = family(user_sig) == "POST_QUANTUM_SIGNATURE"
    user_auth_verified = bool(r.get("publickey_authentication_succeeded") and
                              user_sig not in ("", "NOT_OBSERVED"))

    # Server host-key proposal is live capability evidence. It says nothing
    # about PubkeyAcceptedAlgorithms for user authentication.
    if not server_host_algs:
        pq_sig_assessment = "NOT_VERIFIED"
    elif pq_sig_names:
        pq_sig_assessment = "PQ_HOST_SIGNATURE_ALGORITHM_ADVERTISED"
    else:
        pq_sig_assessment = "NO_PQ_HOST_SIGNATURE_IN_LIVE_SERVER_PROPOSAL"

    # Static remote files/config are deliberately excluded from readiness
    # calculations. They are exposed separately as supplementary inventory.
    remote_inventory = r.get("remote_inventory_status", "NOT_COLLECTED")
    host_keys = r.get("host_key_details", [])
    authorized_entries = r.get("user_keys", [])
    host_types = sorted({x.get("type", "") for x in host_keys if x.get("type")})
    auth_entry_types = sorted({x.get("type", "") for x in authorized_entries if x.get("type")})
    rsa_sizes = sorted({int(x["bits"]) for x in host_keys + authorized_entries
                        if str(x.get("bits", "")).isdigit() and family(x.get("type", "")) == "RSA"})
    rsa_weak = any(n < 2048 for n in rsa_sizes)

    # A successful user-key signature is required before claiming user-signature
    # evidence. A mere configured or authorized_keys entry is not sufficient.
    fully_pq = bool(handshake_observed and hybrid and pq_host_sig_observed and
                    user_auth_verified and pq_user_sig_observed)
    cnsa = "NOT_ASSESSED_BY_THIS_HANDSHAKE"  # No exact CNSA profile validation is inferred.
    rec = []
    if not server_kex_proposal_observed:
        rec.append("No server KEX algorithm proposal was captured; server PQ KEX capabilities remain unverified.")
    elif not handshake_observed:
        rec.append("The server KEX algorithm proposal was captured, so advertised KEX capabilities can be assessed, but no complete handshake was established and no negotiated algorithm can be claimed.")
    if server_kex_proposal_observed and not server_pq_kex:
        rec.append("The server did not advertise a recognized PQ/hybrid KEX in its live KEXINIT proposal. This is a server-side finding, independent of the scanner client's algorithm support.")
    elif server_kex_proposal_observed and server_pq_kex and not hybrid:
        rec.append("The server advertised a PQ/hybrid KEX, but this connection did not negotiate it. Check client support, client proposal policy, and algorithm preference.")
    if server_host_algs and not pq_sig_names:
        rec.append("The live server host-key proposal did not advertise a recognized PQ signature algorithm.")
    if not user_auth_verified:
        rec.append("User-authentication signature was not verified; do not infer it from local key files or authorized_keys entries.")
    if remote_inventory == "COMPLETED":
        rec.append("Treat remote host-key files, authorized_keys entries, and sshd -T output as supplementary inventory, not proof of runtime use.")
    rec.append("Do not claim full PQ readiness until approved KEX, host authentication, and user authentication are independently verified end to end.")

    r["transport_evidence"] = transport
    r["remote_inventory_evidence"] = {
        "status": remote_inventory,
        "host_key_files": host_keys,
        "authorized_keys_entries": authorized_entries,
        "effective_sshd_config_snapshot": r.get("sshd_config", {}),
        "warning": "Filesystem and sshd -T observations are snapshots; they do not prove which key/configuration the running daemon used for this session.",
    }
    if not server_kex_proposal_observed:
        server_pqc_status = "SERVER_CAPABILITY_NOT_VERIFIED"
    elif server_mlkem_kex:
        server_pqc_status = "SERVER_ML_KEM_HYBRID_KEX_ADVERTISED"
    elif server_sntrup_kex:
        server_pqc_status = "SERVER_SNTRUP_HYBRID_ADVERTISED_NOT_NIST_ML_KEM"
    else:
        server_pqc_status = "SERVER_NO_RECOGNIZED_PQ_HYBRID_KEX_ADVERTISED"

    c2s = r.get("negotiated_cipher_client_to_server", "NOT_OBSERVED")
    s2c = r.get("negotiated_cipher_server_to_client", "NOT_OBSERVED")
    observed_tiers=[cipher_strength(x) for x in (c2s,s2c) if x and x != "NOT_OBSERVED"]
    tier_rank={"Low":1,"Medium":2,"High":3}
    worst_cipher_tier=min((x for x in observed_tiers if x in tier_rank),key=lambda x:tier_rank[x],default="Unknown")
    findings, overall_policy_severity = assess_policy(r)
    r["negotiated_cipher_strength"] = worst_cipher_tier
    r["server_protocol_label"] = protocol_label(r.get("server_protocol_version"))
    r["policy_findings"] = findings
    r["overall_policy_severity"] = overall_policy_severity
    return {
        "negotiated_kex_pq_hybrid": hybrid,
        "kex_compliance": "PQ_HYBRID_NEGOTIATED" if hybrid else ("CLASSICAL_KEX_NEGOTIATED" if handshake_observed else "NOT_VERIFIED"),
        "server_pqc_kex_status": server_pqc_status,
        "server_pqc_kex_evidence_source": "LIVE_SERVER_KEXINIT_KEX_ALGORITHM_LIST" if server_kex_proposal_observed else "NOT_VERIFIED",
        "server_pq_hybrid_kex_advertised": bool(server_pq_kex),
        "server_mlkem_hybrid_kex_advertised": bool(server_mlkem_kex),
        "server_sntrup_hybrid_kex_advertised": bool(server_sntrup_kex),
        "server_advertised_pq_kex_algorithms": server_pq_kex,
        "server_configured_pq_kex_algorithms_snapshot": configured_pq_kex,
        "server_configured_pq_kex_snapshot_contains_pq": bool(configured_pq_kex) if r.get("sshd_config") else None,
        "client_local_mlkem_support": bool(client_mlkem_local),
        "client_local_mlkem_algorithms": client_mlkem_local,
        "client_local_sntrup_support": bool(client_sntrup_local),
        "client_proposed_mlkem_algorithms": client_mlkem_proposed,
        "nist_pqc_kem_assessment": kem,
        "nist_pqc_signature_assessment": pq_sig_assessment,
        "nist_pqc_readiness": server_pqc_status,
        "end_to_end_pqc_status": "END_TO_END_PQ_AUTHENTICATION_VERIFIED" if fully_pq else "NOT_VERIFIED_BY_THIS_SESSION",
        "cnsa_2_0_readiness": cnsa,
        "legacy_ssh_rsa_sha1_permitted": "NOT_DETERMINED_FROM_HANDSHAKE",
        "rsa_sha1_signature_observed": host_alg == "ssh-rsa" or user_sig == "ssh-rsa",
        "rsa_sha2_signature_observed": "rsa-sha2-" in host_alg or "rsa-sha2-" in user_sig,
        "rsa_key_sizes_bits": rsa_sizes,
        "rsa_below_2048_present": rsa_weak,
        "common_client_server_kex": common_kex,
        "host_identity_families": sorted({family(x) for x in host_types}),
        "authorized_key_families_snapshot": sorted({family(x) for x in auth_entry_types}),
        "ssh_certificate_detected": bool(r.get("server_host_certificate_presented") or r.get("client_user_certificate_offered")),
        "server_host_certificate_presented": bool(r.get("server_host_certificate_presented")),
        "client_user_certificate_offered": bool(r.get("client_user_certificate_offered")),
        "centralized_authentication_detected": "NOT_DETERMINED_FROM_HANDSHAKE",
        "centralized_ssh_configuration": {"status": remote_inventory, "source": "REMOTE_SSHD_T_SNAPSHOT_ONLY"},
        "pq_signature_algorithms_detected": pq_sig_names,
        "pq_host_signature_observed": pq_host_sig_observed,
        "pq_user_signature_observed": pq_user_sig_observed,
        "common_signature_algorithms": [],
        "common_host_signature_algorithms": [],
        "common_user_signature_algorithms": [],
        "client_server_kex_compatible": bool(common_kex),
        "client_server_signature_compatible": "NOT_DETERMINED_FROM_HANDSHAKE",
        "recommendations": rec,
        "overall_assessment": "FULLY_PQ_READY" if fully_pq else "NOT_DEMONSTRATED",
        "user_authentication_signature_verified": user_auth_verified,
    }

def effective_ssh_config(dest):
    """Return the effective client-side SSH settings without opening a connection."""
    try:
        p = run(["ssh", "-G", dest], timeout=8)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return {}
    cfg = {}
    for line in p.stdout.splitlines():
        parts = line.split(None, 1)
        if len(parts) == 2:
            cfg[parts[0].lower()] = parts[1].strip()
    return cfg


def discover_ssh_auth(dest):
    """Discover scanner and invoking-user SSH identities without exposing private key data."""
    import getpass, os, pwd
    result = {
        "local_user": getpass.getuser(), "scanner_home": str(Path.home()),
        "working_directory": str(Path.cwd()), "discovery_contexts": [],
        "ssh_auth_sock_present": bool(os.environ.get("SSH_AUTH_SOCK")),
        "agent_status": "NOT_CHECKED", "agent_key_count": 0,
        "agent_key_fingerprints": [], "configured_identity_files": [],
        "configured_identity_files_all_contexts": [], "discovered_identity_files": [],
        "usable_unencrypted_identity_files": [], "encrypted_or_unreadable_identity_files": [],
        "identity_file_fingerprints": [], "identities_only": "",
        "pubkey_authentication": "", "preferred_authentications": "",
        "discovery_notes": [],
    }
    contexts=[]
    def add_context(username, home, reason):
        if not username or not home:
            return
        home=str(Path(home).expanduser())
        if Path(home).is_dir() and not any(x["home"]==home for x in contexts):
            contexts.append({"username":username,"home":home,"reason":reason})
    try:
        pw=pwd.getpwuid(os.getuid())
        add_context(pw.pw_name,pw.pw_dir,"scanner_account")
    except Exception:
        add_context(result["local_user"],str(Path.home()),"scanner_account")
    sudo_user=os.environ.get("SUDO_USER")
    if sudo_user and sudo_user not in ("root",result["local_user"]):
        try:
            pw=pwd.getpwnam(sudo_user); add_context(pw.pw_name,pw.pw_dir,"sudo_invoking_user")
        except KeyError: pass
    try:
        cwd_owner=pwd.getpwuid(Path.cwd().stat().st_uid)
        if cwd_owner.pw_name not in ("root",result["local_user"]):
            add_context(cwd_owner.pw_name,cwd_owner.pw_dir,"working_directory_owner")
    except Exception: pass
    env_home=os.environ.get("HOME")
    if env_home and env_home!="/root":
        try:
            st=Path(env_home).stat(); pw=pwd.getpwuid(st.st_uid)
            add_context(pw.pw_name,env_home,"HOME_environment")
        except Exception: pass
    result["discovery_contexts"]=contexts

    candidates=[]; seen=set(); target_host=dest.rsplit("@",1)[-1]
    for ctx in contexts:
        home=ctx["home"]; cfg=str(Path(home)/".ssh"/"config")
        child_env=os.environ.copy()
        child_env.update({"HOME":home,"USER":ctx["username"],"LOGNAME":ctx["username"]})
        cmd=["ssh","-G"]
        if Path(cfg).is_file(): cmd += ["-F",cfg]
        try:
            cp=run(cmd+[dest],timeout=8,env=child_env)
            ids=[]
            for line in cp.stdout.splitlines():
                parts=line.split(None,1)
                if len(parts)!=2: continue
                k,v=parts[0].lower(),parts[1].strip()
                if k=="identityfile": ids.append(v)
                elif ctx["reason"]=="scanner_account" and k in ("identitiesonly","pubkeyauthentication","preferredauthentications"):
                    result[{"identitiesonly":"identities_only","pubkeyauthentication":"pubkey_authentication",
                            "preferredauthentications":"preferred_authentications"}[k]]=v
            if ctx["reason"]=="scanner_account":
                result["configured_identity_files"]=list(dict.fromkeys(ids))
            if not ids:
                ids=[str(Path(home)/".ssh"/n) for n in
                     ("id_rsa","id_ecdsa","id_ecdsa_sk","id_ed25519","id_ed25519_sk","id_xmss","id_dsa")]
            for item in ids:
                if item.startswith("~/"): item=str(Path(home)/item[2:])
                item=item.replace("%d",home).replace("%u",ctx["username"]).replace("%h",target_host)
                item=item.replace("%r",dest.split("@",1)[0] if "@" in dest else ctx["username"]).replace("%p","22")
                path=str(Path(item).expanduser())
                if path not in seen:
                    seen.add(path); candidates.append({"path":path,"context":ctx["username"],"context_reason":ctx["reason"]})
        except (FileNotFoundError,subprocess.TimeoutExpired) as exc:
            result["discovery_notes"].append(f"Could not inspect SSH config for {ctx['username']}: {type(exc).__name__}")
    result["configured_identity_files_all_contexts"]=candidates

    usable=[]
    for c in candidates:
        path=c["path"]
        if not Path(path).is_file(): continue
        try:
            pub=run(["ssh-keygen","-y","-P","","-f",path],timeout=5)
            if pub.returncode==0 and pub.stdout.strip():
                fp=run(["ssh-keygen","-lf","-","-E","sha256"],input_text=pub.stdout,timeout=5)
                parts=fp.stdout.strip().split()
                usable.append(path)
                result["usable_unencrypted_identity_files"].append(path)
                result["discovered_identity_files"].append(c)
                if len(parts)>=2:
                    result["identity_file_fingerprints"].append({
                        "path":path,"fingerprint":parts[1],"key_type":parts[-1].strip("()"),
                        "source_account":c["context"]})
            else:
                result["encrypted_or_unreadable_identity_files"].append(
                    {"path":path,"source_account":c["context"]})
        except (FileNotFoundError,subprocess.TimeoutExpired):
            result["encrypted_or_unreadable_identity_files"].append(
                {"path":path,"source_account":c["context"]})

    try:
        agent=run(["ssh-add","-l","-E","sha256"],timeout=5)
        if agent.returncode==0:
            keys=[x.strip() for x in agent.stdout.splitlines() if x.strip()]
            result["agent_status"]="AVAILABLE_WITH_IDENTITIES"
            result["agent_key_count"]=len(keys); result["agent_key_fingerprints"]=keys
        elif "no identities" in (agent.stderr+agent.stdout).lower():
            result["agent_status"]="AVAILABLE_NO_IDENTITIES"
        elif result["ssh_auth_sock_present"]:
            result["agent_status"]="PRESENT_BUT_UNAVAILABLE"
            result["discovery_notes"].append((agent.stderr or agent.stdout).strip())
        else: result["agent_status"]="NO_AGENT"
    except (FileNotFoundError,subprocess.TimeoutExpired):
        result["agent_status"]="SSH_ADD_UNAVAILABLE"

    if not result["agent_key_count"] and not usable:
        if result["encrypted_or_unreadable_identity_files"]:
            result["discovery_notes"].append(
                "Identity files were found but cannot be used non-interactively without an unlocked SSH agent.")
        else:
            result["discovery_notes"].append(
                "No usable key found in scanner or invoking/working-directory owner SSH paths; no loaded scanner agent identity.")
    return result


def resolve_addresses(host):
    """Resolve all A/AAAA results so multi-address hostnames are visible in reports."""
    try:
        return sorted({x[4][0] for x in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)})
    except (OSError, socket.gaierror):
        return []

def classify_ssh_failure(log, rc):
    """Classify failures precisely without relaxing SSH security defaults."""
    s = (log or "").lower()
    if "remote host identification has changed" in s or "offending " in s and "known_hosts" in s:
        return "HOST_KEY_CHANGED"
    if "no ed25519 host key is known" in s or "no ecdsa host key is known" in s or "no rsa host key is known" in s:
        return "UNKNOWN_HOST_KEY"
    if "host key verification failed" in s:
        return "UNKNOWN_HOST_KEY"
    if "no matching key exchange method found" in s or "no matching key exchange" in s:
        return "KEX_ALGORITHM_MISMATCH"
    if "no matching host key type found" in s or "no matching host key" in s:
        return "HOST_KEY_ALGORITHM_MISMATCH"
    if "no mutual signature algorithm" in s or "no mutual signature" in s:
        return "AUTH_SIGNATURE_ALGORITHM_MISMATCH"
    if "permission denied" in s:
        return "AUTHENTICATION_FAILED"
    if "connection timed out" in s or "operation timed out" in s:
        return "NETWORK_TIMEOUT"
    if "connection refused" in s:
        return "CONNECTION_REFUSED"
    if "could not resolve hostname" in s or "name or service not known" in s:
        return "DNS_RESOLUTION_FAILED"
    if "connection closed" in s or "connection reset" in s:
        return "CONNECTION_CLOSED"
    return f"SSH_FAILED_EXIT_{rc}"

def parse_connection_details(log):
    """Extract the chosen peer address and server key fingerprint from -vvv output."""
    peer = re.findall(r"Connecting to .*?\[([^]]+)\] port \d+", log or "", re.I)
    fp = re.findall(r"Server host key: [^\s]+ (SHA256:[A-Za-z0-9+/=]+)", log or "", re.I)
    return {
        "connected_peer_ip": peer[-1] if peer else "",
        "presented_host_key_fingerprint": fp[-1] if fp else "",
    }

def known_hosts_guidance(dest, cfg, peer_ip=""):
    """Build non-destructive lookup commands for the initiating user's trust stores."""
    host = cfg.get("hostname", dest.rsplit("@", 1)[-1])
    port = cfg.get("port", "22")
    hostkeyalias = cfg.get("hostkeyalias", "")
    names = []
    if hostkeyalias:
        names.append(hostkeyalias)
    else:
        names.append(host)
        if port != "22":
            names[-1] = f"[{host}]:{port}"
    if peer_ip:
        names.append(peer_ip if port == "22" else f"[{peer_ip}]:{port}")
    files = []
    for key in ("userknownhostsfile", "globalknownhostsfile"):
        for item in cfg.get(key, "").split():
            if item.lower() not in ("none",):
                expanded = str(Path(item).expanduser())
                if expanded not in files:
                    files.append(expanded)
    lookups = []
    for name in dict.fromkeys(names):
        for path in files:
            lookups.append(f"ssh-keygen -F {shlex.quote(name)} -f {shlex.quote(path)}")
    return {"effective_known_hosts_files": files, "known_hosts_lookup_commands": lookups,
            "ssh_config_host_name": host, "ssh_config_port": port,
            "ssh_config_host_key_alias": hostkeyalias or None}

def probe_server_transport(dest, timeout, connect_address=None, legacy_compat=False):
    """Capture the live SSH server KEXINIT without trusting host keys or authenticating.

    This probe sends no user key/password and executes no remote command. Host-key
    verification is intentionally not part of this unauthenticated capability probe;
    its peer identity is therefore UNVERIFIED and must never authorize inventory access.
    """
    cfg = effective_ssh_config(dest)
    configured_host = cfg.get("hostname", dest.rsplit("@", 1)[-1])
    identity_alias = cfg.get("hostkeyalias") or configured_host
    cmd = ["ssh", "-vvv", "-N", "-o", f"ConnectTimeout={timeout}",
           "-o", "LogLevel=DEBUG3", "-o", "BatchMode=yes",
           "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
           "-o", "GlobalKnownHostsFile=/dev/null", "-o", "PreferredAuthentications=none",
           "-o", "PubkeyAuthentication=no", "-o", "PasswordAuthentication=no",
           "-o", "KbdInteractiveAuthentication=no", "-o", "GSSAPIAuthentication=no",
           "-o", "IdentitiesOnly=yes"]
    if connect_address:
        cmd += ["-o", f"HostName={connect_address}", "-o", f"HostKeyAlias={identity_alias}"]
    if legacy_compat:
        cmd += ["-o", "KexAlgorithms=+diffie-hellman-group14-sha1",
                "-o", "HostKeyAlgorithms=+ssh-rsa"]
    cmd.append(dest)
    try:
        result = run(cmd, timeout=timeout + 8)
        log = result.stderr or ""
        live = parse_live(log, result.returncode)
        conn = parse_connection_details(log)
        proposal_seen = bool(live.get("server_kex_proposal"))
        negotiated_seen = live.get("negotiated_kex") not in (None, "", "NOT_OBSERVED", "TIMEOUT")
        if proposal_seen and negotiated_seen:
            transport_status = "ASSESSED"
        elif proposal_seen:
            transport_status = "ASSESSED_SERVER_PROPOSAL_ONLY"
        elif negotiated_seen:
            transport_status = "ASSESSED_NEGOTIATED_ONLY"
        else:
            transport_status = "INCOMPLETE"
        complete = transport_status != "INCOMPLETE"
        return {**live, **conn,
                "transport_status": transport_status,
                "transport_probe_exit_code": result.returncode,
                "transport_probe_authentication": "NOT_ATTEMPTED_NO_AUTH_METHODS_ENABLED",
                "transport_peer_identity": "UNVERIFIED_HOST_KEY_NOT_CHECKED",
                "transport_probe_error": "" if complete else log[-4000:]}
    except FileNotFoundError:
        return {"transport_status": "FAILED", "transport_probe_error": "Local ssh executable missing",
                "transport_peer_identity": "UNVERIFIED_HOST_KEY_NOT_CHECKED"}
    except subprocess.TimeoutExpired as exc:
        detail = (exc.stderr or b"").decode(errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return {"transport_status": "INCOMPLETE", "transport_probe_error": detail[-4000:] or "Transport probe timed out",
                "transport_peer_identity": "UNVERIFIED_HOST_KEY_NOT_CHECKED"}


def audit_host(dest, timeout, local, tofu_file=None, legacy_compat=False, connect_address=None, identity_files=None, interactive_auth=False, collect_inventory=False):
    r={"destination":dest,"scan_time_utc":datetime.now(timezone.utc).isoformat(),"auditor_version":VERSION}
    transport_probe = probe_server_transport(dest, timeout, connect_address, legacy_compat)
    # Do not retain or use a host-key fingerprint as an identity/trust decision.
    transport_probe.pop("presented_host_key_fingerprint", None)
    r.update(transport_probe)
    r["transport_peer_identity"] = "NOT_VERIFIED_NO_HOST_KEY_CHECK_PERFORMED"
    r["connect_address_override"] = connect_address or None
    r["resolved_addresses"] = resolve_addresses(dest.rsplit("@", 1)[-1].strip("[]"))
    r["local_client_supported_kex"] = local["kex"]
    r["local_client_supported_signatures"] = local["sig"]
    r["authentication_mode"] = "NOT_ATTEMPTED_TRANSPORT_ONLY" if not collect_inventory else "AUTHENTICATED_INVENTORY_REQUESTED"
    if not collect_inventory:
        assessed = r.get("transport_status") in ("ASSESSED", "ASSESSED_SERVER_PROPOSAL_ONLY", "ASSESSED_NEGOTIATED_ONLY")
        r.update({
            "connection_status": "OK" if assessed else "ERROR",
            "failure_category": "NONE" if assessed else "TRANSPORT_PROBE_INCOMPLETE",
            "inventory_connection_status": "NOT_REQUESTED",
            "inventory_status": "NOT_REQUESTED",
            "remote_inventory_status": "NOT_REQUESTED",
            "inventory_coverage": "Transport-only audit. No remote login, host-key trust, OS inventory, sshd -T, or filesystem inspection was attempted.",
            "host_key_verification": "NOT_PERFORMED_NOT_REQUIRED_FOR_SERVER_PQC_TRANSPORT_ASSESSMENT",
        })
        r.update(classify(r, local))
        return r
    client_cfg = effective_ssh_config(dest)
    configured_host = client_cfg.get("hostname", dest.rsplit("@", 1)[-1])
    r["client_ssh_config"] = {
        "user": client_cfg.get("user", ""),
        "hostname": configured_host,
        "port": client_cfg.get("port", "22"),
        "stricthostkeychecking": client_cfg.get("stricthostkeychecking", ""),
        "checkhostip": client_cfg.get("checkhostip", ""),
        "hostkeyalias": client_cfg.get("hostkeyalias", ""),
        "userknownhostsfile": client_cfg.get("userknownhostsfile", ""),
        "globalknownhostsfile": client_cfg.get("globalknownhostsfile", ""),
        "proxyjump": client_cfg.get("proxyjump", ""),
    }
    r["resolved_addresses"] = resolve_addresses(configured_host)
    r["auth_discovery"] = discover_ssh_auth(dest)
    r["connect_address_override"] = connect_address or None
    # If an explicit address is supplied, connect to that IP while retaining
    # the intended DNS identity for host-key lookup/storage. This avoids a
    # broken resolver without disabling SSH host-key verification.
    identity_alias = client_cfg.get("hostkeyalias") or configured_host
    cmd=["ssh","-vvv","-T","-o",f"BatchMode={'no' if interactive_auth else 'yes'}","-o",f"ConnectTimeout={timeout}",
         "-o","LogLevel=DEBUG3"]
    if interactive_auth:
        # OpenSSH itself prompts on the controlling terminal. Passwords are
        # never read by Python, placed in argv/env, or written to audit output.
        cmd += ["-o", "PreferredAuthentications=publickey,password,keyboard-interactive",
                "-o", "NumberOfPasswordPrompts=1"]
        r["authentication_mode"] = "INTERACTIVE_OPENSSH_PROMPT_PASSWORD_NOT_STORED"
    else:
        r["authentication_mode"] = "NONINTERACTIVE_KEYS_OR_AGENT_ONLY"
    if connect_address:
        cmd += ["-o", f"HostName={connect_address}", "-o", f"HostKeyAlias={identity_alias}"]
    discovered = (r.get("auth_discovery") or {}).get("usable_unencrypted_identity_files", [])
    identity_candidates = list(dict.fromkeys(list(identity_files or []) + discovered))
    for identity in identity_candidates:
        identity_path = str(Path(identity).expanduser())
        cmd += ["-i", identity_path]
    if tofu_file:
        # Explicit opt-in: trust only new keys in a dedicated auditor trust file.
        # Existing system/user trust stores are deliberately not modified.
        tofu_path=Path(tofu_file).expanduser()
        tofu_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if not tofu_path.exists():
            fd=tofu_path.open("a",encoding="utf-8"); fd.close()
            tofu_path.chmod(0o600)
        cmd += ["-o",f"UserKnownHostsFile={tofu_path}","-o","GlobalKnownHostsFile=/dev/null",
                "-o","StrictHostKeyChecking=accept-new"]
        r["trust_mode"]="EXPLICIT_TOFU_DEDICATED_FILE"
        r["tofu_known_hosts_file"]=str(tofu_path)
    else:
        r["trust_mode"]="SYSTEM_SSH_KNOWN_HOSTS_STRICT_NONINTERACTIVE"
    if legacy_compat:
        # Narrow, explicit compatibility additions for older SSH daemons.
        cmd += ["-o","KexAlgorithms=+diffie-hellman-group14-sha1",
                "-o","HostKeyAlgorithms=+ssh-rsa",
                "-o","PubkeyAcceptedAlgorithms=+ssh-rsa"]
        r["legacy_compatibility_mode"]=True
    else:
        r["legacy_compatibility_mode"]=False
    cmd += [dest,"bash -s"]
    try:
        if interactive_auth:
            # Keep protocol diagnostics in a private temporary file while
            # allowing ssh to read the password from /dev/tty. stderr must not
            # be piped: OpenSSH renders its password prompt there.
            with tempfile.NamedTemporaryFile(prefix="ssh-pqc-", suffix=".log", mode="w+", encoding="utf-8") as diag:
                os.chmod(diag.name, 0o600)
                interactive_cmd = cmd[:]
                interactive_cmd[1:1] = ["-E", diag.name]
                p = subprocess.run(interactive_cmd, input=REMOTE_AUDIT, text=True,
                                   stdout=subprocess.PIPE, stderr=None,
                                   timeout=timeout+15, check=False)
                diag.flush(); diag.seek(0); log = diag.read()
        else:
            p=run(cmd,REMOTE_AUDIT,timeout+15)
            log = p.stderr or ""
    except FileNotFoundError:
        return {**r,"connection_status":"ERROR","failure_category":"LOCAL_SSH_MISSING",
                "error":"Local ssh executable missing"}
    except subprocess.TimeoutExpired:
        return {**r,"connection_status":"ERROR","failure_category":"SSH_TIMEOUT",
                "error":"SSH process exceeded the configured timeout"}

    log = log or ""
    authenticated_live = parse_live(log,p.returncode)
    r["inventory_session_negotiated_kex"] = authenticated_live.get("negotiated_kex", "NOT_OBSERVED")
    r["inventory_session_hostkey_algorithm"] = authenticated_live.get("negotiated_hostkey_algorithm", "NOT_OBSERVED")
    # The no-auth probe is the primary source for server transport capability.
    # Keep authentication facts from the inventory attempt separate.
    r.update({k:v for k,v in authenticated_live.items() if k in (
        "authenticated_method", "user_auth_signature", "server_host_certificate_presented",
        "client_user_certificate_offered", "offered_user_key_fingerprints",
        "user_key_accepted", "publickey_authentication_succeeded", "auth_test_result")})
    if transport_probe.get("transport_status") in ("ASSESSED", "ASSESSED_SERVER_PROPOSAL_ONLY", "ASSESSED_NEGOTIATED_ONLY"):
        for key in ("negotiated_kex", "negotiated_hostkey_algorithm", "negotiated_cipher",
                    "negotiated_mac", "client_kex_proposal", "server_kex_proposal",
                    "client_hostkey_proposal", "server_hostkey_proposal",
                    "presented_host_key_fingerprint", "connected_peer_ip"):
            if transport_probe.get(key) not in (None, "", "NOT_OBSERVED"):
                r[key] = transport_probe[key]
    else:
        r.update({k:v for k,v in authenticated_live.items() if k not in (
            "authenticated_method", "user_auth_signature", "server_host_certificate_presented",
            "client_user_certificate_offered", "offered_user_key_fingerprints",
            "user_key_accepted", "publickey_authentication_succeeded", "auth_test_result")})
        r.update(parse_connection_details(log))
        r["transport_status"] = "ASSESSED_FROM_AUTHENTICATED_SESSION" if r.get("negotiated_kex") not in (None,"","NOT_OBSERVED") else "FAILED"
    r["local_client_supported_kex"]=local["kex"]
    r["local_client_supported_signatures"]=local["sig"]

    if p.returncode:
        category = classify_ssh_failure(log, p.returncode)
        r["connection_status"]="ERROR"
        r["failure_category"]=category
        r["inventory_connection_status"]="BLOCKED"
        r["error"]=(log or p.stdout)[-5000:]
        r["inventory_status"]="NOT_RUN"
        r["remote_inventory_status"]="NOT_COLLECTED_AUTHENTICATION_OR_TRANSPORT_BLOCKED"
        r["inventory_block_reason"]=category
        if category in ("UNKNOWN_HOST_KEY", "HOST_KEY_CHANGED"):
            r["host_key_verification"]="FAILED"
            r["known_hosts_diagnostics"]=known_hosts_guidance(
                dest, client_cfg, r.get("connected_peer_ip", ""))
            if category == "HOST_KEY_CHANGED":
                r["remediation_recommendations"]=[
                    "STOP: the presented host key conflicts with a previously trusted key. Verify whether this is a legitimate rebuild, DNS error, or interception before changing trust.",
                    "Compare the offending known_hosts entry and presented fingerprint using an independent trusted channel.",
                    "Do not remove or replace the old key automatically."
                ]
            else:
                r["remediation_recommendations"]=[
                    "No trusted host-key entry was found for this destination; this is a trust-on-first-use condition, not proof that the host is malicious.",
                    "Verify the presented fingerprint through a trusted console or independent channel before accepting it.",
                    "For a verified fleet audit, rerun with --trust-on-first-use to use the dedicated auditor trust file; normal user/system known_hosts files remain untouched.",
                    "If multiple DNS addresses are returned, verify each address presents the expected fingerprint."
                ]
        else:
            if category == "AUTHENTICATION_FAILED":
                auth = r.get("auth_discovery", {})
                if auth.get("agent_key_count") or auth.get("usable_unencrypted_identity_files"):
                    r["remediation_recommendations"] = [
                        "SSH authentication failed even though local key material was discovered. Review the offered-key and server rejection lines in the SSH diagnostic; the key may not be authorized for this remote account.",
                        "Check whether the discovered key fingerprint is authorized for the requested remote account, or whether the host uses a different authentication backend."
                    ]
                else:
                    r["remediation_recommendations"] = [
                        "The auditor discovered no usable local private key and no loaded SSH-agent identity for this scanning account.",
                        "If the key is encrypted, unlock it in ssh-agent before running the audit; the auditor remains non-interactive and will not prompt for a passphrase.",
                        "If the target requires a password or interactive MFA, configure a non-interactive approved authentication method for inventory collection; the auditor does not store or prompt for passwords."
                    ]
            if r.get("presented_host_key_fingerprint") and (
                "permanently added" in log.lower() or "found key in" in log.lower()
                or "hostkeyalias:" in log.lower() or "server host key:" in log.lower()
            ):
                r["host_key_verification"]="PASSED"
            else:
                r["host_key_verification"]="NOT_CONFIRMED"
            if not r.get("remediation_recommendations"):
                r["remediation_recommendations"]=[
                    "Review the captured SSH diagnostic and resolve the reported failure stage before treating the host as assessed."
                ]
        # Keep the observed KEX/host-key/cipher facts even though the authenticated
        # remote inventory command did not run. This is a partial transport assessment.
        r.update(classify(r,local))
        r["inventory_status"]="NOT_RUN"
        r["inventory_coverage"]="NOT COLLECTED: SSH session did not pass authentication/host verification."
        return r

    d=parse_remote(p.stdout); m=d["meta"]
    r.update({"connection_status":"OK","inventory_connection_status":"COMPLETED","failure_category":"NONE","host_key_verification":"PASSED",
      "hostname":m.get("hostname",""),"os":m.get("os",""),
      "kernel":m.get("kernel",""),
      "sshd_version":m.get("sshd_version",""),"passwordless_sudo":m.get("passwordless_sudo","unknown"),
      "host_key_details":d["host_keys"],"host_key_types":sorted({x["type"] for x in d["host_keys"]}),
      "user_keys":d["user_keys"],"authorized_key_types":sorted({x["type"] for x in d["user_keys"]}),
      "sshd_config":d["config"],
      "server_advertised_kex":r.get("server_kex_proposal",[]),
      "server_configured_kex_snapshot":comma(d["config"].get("kexalgorithms","")),
      "server_configured_hostkey_algorithms_snapshot":comma(d["config"].get("hostkeyalgorithms","")),
      "server_configured_user_signature_algorithms_snapshot":comma(d["config"].get("pubkeyacceptedalgorithms","")),
      "inventory_status":"COMPLETED", "remote_inventory_status":"COMPLETED"})
    r["inventory_coverage"]=("Passwordless sudo available; conventional files inventoried. External identity backends need separate review."
       if r["passwordless_sudo"]=="yes" else "PARTIAL: sudo unavailable; protected files may be unreadable. External identity sources not enumerated.")
    r.update(classify(r,local))
    return r

def summary(reports):
    transport=[r for r in reports if r.get("transport_status") in ("ASSESSED", "ASSESSED_SERVER_PROPOSAL_ONLY", "ASSESSED_NEGOTIATED_ONLY", "ASSESSED_FROM_AUTHENTICATED_SESSION")]
    inventory=[r for r in reports if r.get("remote_inventory_status")=="COMPLETED"]
    inventory_requested=[r for r in reports if r.get("authentication_mode") not in (None, "NOT_ATTEMPTED_TRANSPORT_ONLY")]
    inventory_not_requested=[r for r in reports if r not in inventory_requested]
    inventory_incomplete=[r for r in inventory_requested if r.get("remote_inventory_status")!="COMPLETED"]
    def pct(items, pred): return round(100*sum(bool(pred(x)) for x in items)/len(items),1) if items else None
    mlkem_hosts = [x for x in transport if x.get("server_mlkem_hybrid_kex_advertised") is True]
    sntrup_hosts = [x for x in transport if x.get("server_sntrup_hybrid_kex_advertised") is True]
    pq_hosts = [x for x in transport if x.get("server_pq_hybrid_kex_advertised") is True]
    # Every chart uses the same fleet denominator. Cipher tier and policy severity
    # are independent dimensions: a strong cipher does not erase a PQC/policy finding.
    cipher_counts={tier:sum(1 for x in reports if x.get("negotiated_cipher_strength")==tier)
                   for tier in ("High","Medium","Low")}
    cipher_counts["Unknown"]=sum(1 for x in reports if x.get("negotiated_cipher_strength") not in ("High","Medium","Low"))
    protocol_counts={label:sum(1 for x in reports if x.get("server_protocol_label")==label)
                     for label in ("SSH-2","SSH-1","SSH-1.99 compatibility")}
    protocol_counts["Unknown"]=sum(1 for x in reports if x.get("server_protocol_label") not in ("SSH-2","SSH-1","SSH-1.99 compatibility"))
    severity_counts={sev:sum(1 for x in reports if x.get("overall_policy_severity")==sev)
                     for sev in ("CRITICAL","HIGH","MEDIUM","LOW","UNASSESSED")}
    return {
      "hosts_scanned":len(reports),
      "cipher_strength_counts":cipher_counts,
      "protocol_version_counts":protocol_counts,
      "policy_severity_counts":severity_counts,
      "hosts_transport_assessed":len(transport),
      "hosts_transport_not_assessed":len(reports)-len(transport),
      "hosts_inventory_requested":len(inventory_requested),
      "hosts_inventory_completed":len(inventory),
      "hosts_inventory_blocked_or_incomplete":len(inventory_incomplete),
      "hosts_inventory_not_requested":len(inventory_not_requested),
      "server_pq_hybrid_kex_advertised_count":len(pq_hosts),
      "server_mlkem_hybrid_kex_advertised_count":len(mlkem_hosts),
      "server_sntrup_hybrid_kex_advertised_count":len(sntrup_hosts),
      "server_pq_hybrid_kex_advertised_percent":pct(transport,lambda x:x.get("server_pq_hybrid_kex_advertised") is True),
      "server_mlkem_hybrid_kex_advertised_percent":pct(transport,lambda x:x.get("server_mlkem_hybrid_kex_advertised") is True),
      "server_sntrup_hybrid_kex_advertised_percent":pct(transport,lambda x:x.get("server_sntrup_hybrid_kex_advertised") is True),
      "pq_hybrid_kex_negotiated_percent":pct(transport,lambda x:x.get("negotiated_kex_pq_hybrid")),
      "ml_kem_hybrid_negotiated_percent":pct(transport,lambda x:"ML_KEM_HYBRID_NEGOTIATED" in x.get("nist_pqc_kem_assessment", "")),
      "pq_host_signature_advertised_percent":pct(transport,lambda x:bool(x.get("pq_signature_algorithms_detected"))),
      "legacy_ssh_rsa_sha1_observed_percent":pct(transport,lambda x:x.get("rsa_sha1_signature_observed") is True),
      "cnsa_2_0_observed_percent":pct(transport,lambda x:x.get("cnsa_2_0_readiness")=="CNSA_2_0_REQUIREMENTS_OBSERVED"),
      "fully_pq_ready_percent":pct(inventory,lambda x:x.get("overall_assessment")=="FULLY_PQ_READY")
    }

def esc(x):
    if isinstance(x,(dict,list)): x=json.dumps(x,ensure_ascii=False)
    return html.escape(str(x if x is not None else ""))

def donut_svg(title, counts, colors, total_hosts):
    total=max(1,sum(counts.values()))
    circumference=2*3.141592653589793*68
    offset=0.0
    segments=[]
    for label,count in counts.items():
        if not count: continue
        length=circumference*count/total
        segments.append(f'<circle cx="100" cy="100" r="68" fill="none" stroke="{colors[label]}" stroke-width="19" stroke-dasharray="{length:.2f} {circumference-length:.2f}" stroke-dashoffset="{-offset:.2f}" transform="rotate(-90 100 100)"/>')
        offset+=length
    svg=''.join(segments) or f'<circle cx="100" cy="100" r="68" fill="none" stroke="#d9e0e8" stroke-width="19"/>'
    return f'<div class="donut-wrap"><svg viewBox="0 0 200 200" role="img" aria-label="{esc(title)} distribution">{svg}<text x="100" y="94" text-anchor="middle" class="donut-total">{total_hosts}</text><text x="100" y="116" text-anchor="middle" class="donut-label">TOTAL HOSTS</text></svg></div>'


def write_html(reports,path):
    sm=summary(reports)
    cipher_counts=sm["cipher_strength_counts"]
    protocol_counts=sm["protocol_version_counts"]
    severity_counts=sm["policy_severity_counts"]
    cipher_colors={"High":"#16a36a","Medium":"#e7a52b","Low":"#d94b4b","Unknown":"#9aa6b2"}
    protocol_colors={"SSH-2":"#16a36a","SSH-1":"#d94b4b","SSH-1.99 compatibility":"#e7a52b","Unknown":"#9aa6b2"}
    severity_colors={"CRITICAL":"#a92338","HIGH":"#e05b3f","MEDIUM":"#e7a52b","LOW":"#16a36a","UNASSESSED":"#9aa6b2"}
    fleet_total=max(1,sm["hosts_scanned"])
    cipher_legend=''.join(f'<li><i style="background:{cipher_colors[k]}"></i><span>{esc(k)}</span><b>{v} · {round(v/fleet_total*100,1)}%</b></li>' for k,v in cipher_counts.items())
    protocol_legend=''.join(f'<li><i style="background:{protocol_colors[k]}"></i><span>{esc(k)}</span><b>{v} · {round(v/fleet_total*100,1)}%</b></li>' for k,v in protocol_counts.items())
    severity_chart_legend=''.join(f'<li><i style="background:{severity_colors[k]}"></i><span>{esc(k.title())}</span><b>{v} · {round(v/fleet_total*100,1)}%</b></li>' for k,v in severity_counts.items())
    severity_legend=''.join(f'<span class="sev-count {k.lower()}">{k}: {v}</span>' for k,v in severity_counts.items() if v)
    transport_count=sm.get("hosts_transport_assessed",0)
    inventory_count=sm.get("hosts_inventory_completed",0)
    pq_count=sm.get("server_pq_hybrid_kex_advertised_count",0)
    mlkem_count=sm.get("server_mlkem_hybrid_kex_advertised_count",0)
    kpis=[("Hosts in inventory",sm["hosts_scanned"]),("Transport assessed",transport_count),("PQ hybrid advertised",pq_count),("ML-KEM advertised",mlkem_count),("Authenticated inventory",inventory_count)]
    cards=''.join(f'<article class="kpi"><strong>{esc(v)}</strong><span>{esc(k)}</span></article>' for k,v in kpis)

    rows=[]; details=[]
    sev_icon={"CRITICAL":"⛔","HIGH":"🔴","MEDIUM":"🟠","LOW":"🟢","UNASSESSED":"⚪"}
    sev_class={"CRITICAL":"critical","HIGH":"high","MEDIUM":"medium","LOW":"low","UNASSESSED":"unknown"}
    for i,r in enumerate(reports):
        host=r.get("hostname") or r.get("destination")
        sev=r.get("overall_policy_severity","UNASSESSED")
        icon=sev_icon.get(sev,"⚪"); sc=sev_class.get(sev,"unknown")
        c2s=r.get("negotiated_cipher_client_to_server","NOT_OBSERVED")
        s2c=r.get("negotiated_cipher_server_to_client","NOT_OBSERVED")
        if c2s=="NOT_OBSERVED": c2s=r.get("negotiated_cipher","NOT_OBSERVED")
        if s2c=="NOT_OBSERVED": s2c=r.get("negotiated_cipher","NOT_OBSERVED")
        findings=r.get("policy_findings",[])
        finding_text='; '.join(f'{x["severity"]}: {x["title"]}' for x in findings) or "No policy findings from observed evidence"
        rows.append(f'''<tr data-search="{esc(' '.join([host,r.get('destination',''),c2s,s2c,r.get('negotiated_kex',''),r.get('server_protocol_label',''),finding_text]))}">
<td><a href="#host-{i}">{esc(host)}</a><small>{esc(r.get('destination'))}</small></td>
<td><span class="severity {sc}">{icon} {esc(sev)}</span></td>
<td>{esc(r.get('server_protocol_label','Unknown'))}<small>{esc(r.get('server_protocol_version','NOT_OBSERVED'))}</small></td>
<td>{esc(c2s)}<small>Client → server</small>{esc(s2c)}<small>Server → client</small></td>
<td>{esc(r.get('negotiated_cipher_strength','Unknown'))}</td>
<td>{esc(r.get('negotiated_kex','NOT_OBSERVED'))}</td>
<td>{esc(', '.join(r.get('server_advertised_pq_kex_algorithms',[])) or 'None observed')}</td>
<td>{esc(finding_text)}</td>
</tr>''')

        def list_or_none(items):
            return ''.join(f'<li><code>{esc(x)}</code></li>' for x in items) or '<li class="muted">Not observed in live proposal</li>'
        server_ciphers=list(dict.fromkeys((r.get('server_ciphers_client_to_server') or [])+(r.get('server_ciphers_server_to_client') or [])))
        server_macs=list(dict.fromkeys((r.get('server_macs_client_to_server') or [])+(r.get('server_macs_server_to_client') or [])))
        server_compression=list(dict.fromkeys((r.get('server_compression_client_to_server') or [])+(r.get('server_compression_server_to_client') or [])))
        server_signatures=r.get('server_advertised_signature_algorithms',[]) or []
        server_kex=r.get('server_kex_proposal',[]) or []
        server_hostkeys=r.get('server_hostkey_proposal',[]) or []
        findings_html=''.join(f'<li><span class="severity {sev_class.get(x["severity"],"unknown")}">{sev_icon.get(x["severity"],"⚪")} {esc(x["severity"])}</span> <b>{esc(x["area"])}:</b> {esc(x["title"])} — {esc(x["detail"])}</li>' for x in findings) or '<li>No adverse policy finding from the evidence collected.</li>'
        inventory_state=r.get('remote_inventory_status','NOT_COLLECTED')
        config_snapshot=r.get('sshd_config',{}) or {}
        config_html=''.join(f'<tr><th>{esc(k)}</th><td><code>{esc(v)}</code></td></tr>' for k,v in sorted(config_snapshot.items())) or '<tr><td colspan="2" class="muted">Not collected (transport-only mode)</td></tr>'
        details.append(f'''<details class="host-detail" id="host-{i}"><summary><span>{esc(host)} <small>{esc(r.get('destination'))}</small></span><span class="severity {sc}">{icon} {esc(sev)}</span></summary>
<div class="detail-grid">
<div class="detail-card"><h4>Protocol & session</h4><p><b>SSH protocol:</b> {esc(r.get('server_protocol_label','Unknown'))} ({esc(r.get('server_protocol_version','NOT_OBSERVED'))})</p><p><b>Server software banner:</b> {esc(r.get('server_software_version_banner','NOT_OBSERVED'))}</p><p><b>Transport:</b> {esc(r.get('transport_status','INCOMPLETE'))}</p><p><b>Negotiated KEX:</b> <code>{esc(r.get('negotiated_kex','NOT_OBSERVED'))}</code></p><p><b>Negotiated host-key algorithm:</b> <code>{esc(r.get('negotiated_hostkey_algorithm','NOT_OBSERVED'))}</code></p><p><b>Cipher client → server:</b> <code>{esc(c2s)}</code> ({esc(cipher_strength(c2s))})</p><p><b>Cipher server → client:</b> <code>{esc(s2c)}</code> ({esc(cipher_strength(s2c))})</p><p><b>Authenticated inventory:</b> {esc(inventory_state)}</p><p><b>OS:</b> {esc(r.get('os') or 'Not collected')}</p><p><b>OpenSSH:</b> {esc(r.get('sshd_version') or r.get('server_software_version_banner') or 'Not collected')}</p></div>
<div class="detail-card"><h4>Server-advertised KEX algorithms</h4><ul>{list_or_none(server_kex)}</ul><h4>PQC capability</h4><p>{esc(r.get('server_pqc_kex_status','NOT_VERIFIED'))}</p><p><b>ML-KEM:</b> { 'Advertised' if r.get('server_mlkem_hybrid_kex_advertised') else 'Not observed' } · <b>SNTRUP:</b> { 'Advertised' if r.get('server_sntrup_hybrid_kex_advertised') else 'Not observed' }</p></div>
<div class="detail-card"><h4>Server-advertised ciphers</h4><ul>{list_or_none(server_ciphers)}</ul><h4>Server-advertised MACs</h4><ul>{list_or_none(server_macs)}</ul><h4>Server-advertised compression</h4><ul>{list_or_none(server_compression)}</ul></div>
<div class="detail-card"><h4>Host-key algorithms</h4><ul>{list_or_none(server_hostkeys)}</ul><h4>Server signature algorithms (EXT_INFO)</h4><ul>{list_or_none(server_signatures)}</ul><h4>Client capabilities (separate)</h4><p><b>Local ML-KEM support:</b> {esc(r.get('client_local_mlkem_support','Unknown'))}</p><p><b>Client proposed KEX:</b></p><ul>{list_or_none(r.get('client_kex_proposal',[]))}</ul></div>
<div class="detail-card wide"><h4>Policy findings</h4><ul class="finding-list">{findings_html}</ul><p><b>NIST PQC:</b> {esc(r.get('nist_pqc_readiness','NOT_ASSESSED'))}; <b>KEM:</b> {esc(r.get('nist_pqc_kem_assessment','NOT_ASSESSED'))}; <b>Signature:</b> {esc(r.get('nist_pqc_signature_assessment','NOT_ASSESSED'))}</p><p><b>CNSA 2.0:</b> {esc(r.get('cnsa_2_0_readiness','NOT_ASSESSED'))}</p><p><b>Inventory coverage:</b> {esc(r.get('inventory_coverage','Not collected'))}</p><h4>Supplemental effective sshd -T snapshot</h4><div class="table-wrap"><table><tbody>{config_html}</tbody></table></div><small>Only present when authenticated remote inventory was explicitly collected. This is configuration evidence, not proof of the exact algorithms used in the live session.</small></div>
</div></details>''')

    generated=esc(datetime.now(timezone.utc).isoformat())
    doc=f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>SSH Fleet Cryptographic Posture v{VERSION}</title>
<style>
:root{{--bg:#0b1220;--panel:#121d2e;--panel2:#172438;--line:#26364b;--text:#e8eef6;--muted:#9aaabd;--blue:#6aa9ff;--green:#20bd82;--amber:#f0b64b;--red:#f16b6b;--critical:#ff3b4e}}
*{{box-sizing:border-box}}body{{margin:0;background:linear-gradient(145deg,#0b1220,#101c2d 55%,#0b1220);color:var(--text);font:14px/1.5 Inter,ui-sans-serif,system-ui,Segoe UI,Arial}}header{{padding:28px clamp(18px,4vw,60px);border-bottom:1px solid var(--line);background:#0d1727}}header h1{{margin:0;font-size:clamp(24px,3vw,34px);letter-spacing:-.5px}}header p{{margin:5px 0 0;color:var(--muted)}}main{{max-width:1700px;margin:0 auto;padding:24px clamp(14px,3vw,42px) 60px}}h2{{font-size:19px;margin:0 0 14px}}h3{{font-size:15px;margin:0 0 12px}}small,.muted{{display:block;color:var(--muted);font-size:11px}}.kpis{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:18px 0}}.kpi,.panel,.chart-card,.detail-card,.host-detail{{background:linear-gradient(160deg,#152238,#111c2d);border:1px solid var(--line);border-radius:14px;box-shadow:0 12px 30px #0002}}.kpi{{padding:16px}}.kpi strong{{display:block;font-size:27px;color:#fff}}.kpi span{{color:var(--muted);font-size:12px}}.chart-grid{{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px;margin:18px 0}}.chart-card{{padding:18px;display:grid;grid-template-columns:minmax(180px,230px) 1fr;align-items:center;gap:12px}}.chart-note{{color:var(--muted);font-size:11px;line-height:1.45;margin:-8px 0 8px;max-width:360px}}.donut-wrap{{width:100%;max-width:220px;margin:auto}}.donut-wrap svg{{width:100%;display:block;overflow:visible}}.donut-total{{font-size:31px;font-weight:750;fill:var(--text)}}.donut-label{{font-size:9px;letter-spacing:1.4px;fill:var(--muted)}}.legend{{list-style:none;margin:0;padding:0}}.legend li{{display:grid;grid-template-columns:12px 1fr auto;align-items:center;gap:9px;padding:8px 0;border-bottom:1px solid #ffffff10}}.legend i{{width:10px;height:10px;border-radius:50%}}.legend span{{color:var(--muted)}}.legend b{{font-variant-numeric:tabular-nums}}.panel{{padding:18px;margin-top:18px}}.severity-legend{{display:flex;flex-wrap:wrap;gap:8px;margin:8px 0 14px}}.sev-count{{font-size:11px;border-radius:30px;padding:5px 9px;background:#ffffff0c}}.sev-count.critical{{color:#ff7b86}}.sev-count.high{{color:#ff9d64}}.sev-count.medium{{color:#f2c76a}}.sev-count.low{{color:#4ed6a3}}.sev-count.unassessed{{color:#a9b6c5}}.searchbar{{display:flex;gap:10px;flex-wrap:wrap;margin:12px 0}}input,select{{background:#0c1726;color:var(--text);border:1px solid var(--line);border-radius:8px;padding:10px 12px}}input{{min-width:min(340px,100%)}}table{{width:100%;border-collapse:collapse;min-width:1050px}}.table-wrap{{overflow-x:auto}}th,td{{padding:11px 10px;border-bottom:1px solid #ffffff12;text-align:left;vertical-align:top}}th{{font-size:11px;color:#aebdd0;text-transform:uppercase;letter-spacing:.6px;background:#ffffff06;position:sticky;top:0}}td{{font-size:12px}}td small{{margin-top:3px}}a{{color:#8dbdff;text-decoration:none}}a:hover{{text-decoration:underline}}.severity{{display:inline-flex;align-items:center;gap:5px;padding:4px 8px;border-radius:7px;font-weight:750;font-size:11px;white-space:nowrap}}.severity.critical{{background:#5a1722;color:#ff9aa4;border:1px solid #8b2634}}.severity.high{{background:#512b19;color:#ffb17e;border:1px solid #8b4829}}.severity.medium{{background:#4b3c19;color:#f5d47e;border:1px solid #80672b}}.severity.low{{background:#123c32;color:#70e2b7;border:1px solid #1b7058}}.severity.unknown{{background:#283548;color:#b7c4d3;border:1px solid #40516a}}.host-detail{{margin-top:10px;overflow:hidden}}.host-detail summary{{padding:14px 16px;display:flex;justify-content:space-between;gap:12px;align-items:center;cursor:pointer;list-style:none}}.host-detail summary::-webkit-details-marker{{display:none}}.host-detail summary:after{{content:'＋';color:var(--blue);font-size:18px;margin-left:10px}}.host-detail[open] summary:after{{content:'−'}}.host-detail summary span:first-child{{font-weight:700}}.detail-grid{{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px;padding:0 12px 12px}}.detail-card{{padding:14px;border-radius:10px;background:#0f1a2a;box-shadow:none}}.detail-card h4{{margin:0 0 8px;color:#c6d7ec}}.detail-card p{{margin:5px 0;color:#c4d0df;overflow-wrap:anywhere}}.detail-card ul{{margin:5px 0 12px;padding-left:18px;max-height:180px;overflow:auto}}.detail-card li{{margin:4px 0;color:#c4d0df;overflow-wrap:anywhere}}.detail-card code{{color:#9fc6ff;overflow-wrap:anywhere}}.detail-card.wide{{grid-column:1/-1}}.finding-list{{max-height:none!important}}.notice{{border:1px solid #375273;background:#10243a;border-radius:11px;padding:13px 15px;color:#b9cbe0;margin:14px 0}}footer{{margin-top:28px;color:var(--muted);font-size:11px;border-top:1px solid var(--line);padding-top:18px}}@media(max-width:950px){{.chart-grid{{grid-template-columns:1fr}}}}@media(max-width:650px){{.chart-card{{grid-template-columns:1fr}}.donut-wrap{{max-width:185px}}.detail-grid{{grid-template-columns:1fr}}.detail-card.wide{{grid-column:auto}}}}
</style></head><body><header><h1>SSH Fleet Cryptographic Posture</h1><p>Server-side SSH protocol, cipher strength, PQC capability and policy assessment · Auditor v{VERSION}</p><p>Generated {generated}</p></header><main>
<div class="notice"><b>Assessment scope:</b> Cipher strength is categorized from the negotiated transport cipher, using the weaker observed direction for each host. The server's advertised cipher, KEX, MAC and host-key algorithm lists are shown separately as server capability. Protocol distribution refers to SSH protocol banners (SSH-1 / SSH-1.99 / SSH-2), not TLS or SSL. Scanner/client capabilities are displayed separately and never used to infer server capability. PQ readiness gaps are distinguished from proof of currently broken classical cryptography.</div>
<section class="kpis">{cards}</section>
<section class="chart-grid">
<article class="chart-card"><div><h2>Negotiated cipher strength</h2><p class="chart-note">Encryption strength only. Independent of policy severity and PQC migration findings.</p>{donut_svg('Negotiated cipher strength',cipher_counts, cipher_colors,sm['hosts_scanned'])}</div><ul class="legend">{cipher_legend}</ul></article>
<article class="chart-card"><div><h2>SSH protocol versions</h2><p class="chart-note">Protocol version observed for each host.</p>{donut_svg('SSH protocol versions',protocol_counts,protocol_colors,sm['hosts_scanned'])}</div><ul class="legend">{protocol_legend}</ul></article>
<article class="chart-card"><div><h2>Policy severity by host</h2><p class="chart-note">Highest observed policy finding per host. This is not a cipher-strength score.</p>{donut_svg('Policy severity by host',severity_counts,severity_colors,sm['hosts_scanned'])}</div><ul class="legend">{severity_chart_legend}</ul></article>
</section>
<section class="panel"><h2>Policy severity overview</h2><div class="severity-legend">{severity_legend}</div><p class="muted">Severity is the highest observed finding per host. A host can have a High cipher tier and still receive High or Medium policy severity for a separate issue, such as PQC migration readiness or advertised legacy algorithms. Critical/High include deprecated protocol or cryptographic choices; PQC migration gaps are labeled as readiness gaps, not claims that classical cryptography is already broken.</p></section>
<section class="panel"><h2>Fleet host policy compliance</h2><div class="searchbar"><input id="hostSearch" placeholder="Filter by host, cipher, KEX or finding" oninput="filterHosts()"><select id="severityFilter" onchange="filterHosts()"><option value="">All severities</option><option>CRITICAL</option><option>HIGH</option><option>MEDIUM</option><option>LOW</option><option>UNASSESSED</option></select></div><div class="table-wrap"><table id="fleet"><thead><tr><th>Host</th><th>Severity</th><th>SSH protocol</th><th>Negotiated cipher (both directions)</th><th>Cipher tier</th><th>Negotiated KEX</th><th>Server PQ capability</th><th>Policy findings</th></tr></thead><tbody>{''.join(rows)}</tbody></table></div></section>
<section class="panel"><h2>Cryptographic posture by host</h2><p class="muted">Expand a host to inspect its live server-advertised KEX, ciphers, MACs and host-key algorithms, plus the negotiated session and separately reported scanner capabilities.</p>{''.join(details)}</section>
<footer>Auditor v{VERSION}. This is a technical posture assessment, not a formal certification. Cipher tiers are a documented heuristic; validated agaist a cryptographic baseline. SSH-2 is assessed here; TLS/SSL requires a separate service audit. Remote OS, sshd configuration and filesystem inventory are shown only when authenticated inventory was explicitly requested and completed. The transport-only probe does not authenticate or validate host identity.</footer>
</main><script>
function filterHosts(){{const q=document.getElementById('hostSearch').value.toLowerCase();const sev=document.getElementById('severityFilter').value;document.querySelectorAll('#fleet tbody tr').forEach(row=>{{const txt=(row.innerText+' '+row.dataset.search).toLowerCase();const okq=!q||txt.includes(q);const oks=!sev||row.innerText.includes(sev);row.style.display=okq&&oks?'':'none';}});}}
</script></body></html>'''
    path.write_text(doc,encoding="utf-8")

def atomic_write_text(path, content):
    """Atomically replace a report, including an older root-owned file in a writable directory."""
    import tempfile
    path = Path(path).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def main():
    ap=argparse.ArgumentParser(description=f"Read-only Linux SSH/PQC auditor v{VERSION}")
    ap.add_argument("--host",action="append",help="SSH destination; repeatable")
    ap.add_argument("--inventory",help="File with one SSH destination per line")
    ap.add_argument("--output-dir", default=".",
                    help="Directory for the single consolidated fleet report (default: current directory)")
    ap.add_argument("--csv",help="Optional fleet CSV summary output")
    ap.add_argument("--json",help="Optional consolidated fleet JSON path; default: ssh-pqc-fleet-v0103.json")
    ap.add_argument("--html",help="Optional consolidated fleet HTML path; default: ssh-pqc-fleet-v0103.html")
    ap.add_argument("--connect-timeout",type=int,default=10,
                    help="SSH connection timeout in seconds (default: 10)")
    ap.add_argument("--trust-on-first-use",action="store_true",
                    help="For the separate authenticated inventory stage only: after independently verifying target fingerprints, accept new keys into a dedicated auditor trust file")
    ap.add_argument("--tofu-known-hosts",default="~/.ssh/ssh-pqc-auditor_known_hosts",
                    help="Dedicated trust file used only with --trust-on-first-use")
    ap.add_argument("--legacy-compat",action="store_true",
                    help="Explicitly enable limited legacy KEX/RSA-SHA1 compatibility for old servers; use only on trusted networks")
    ap.add_argument("--connect-address",
                    help="Connect to this IP/address instead of resolving the destination hostname; used by both transport probe and authenticated inventory")
    ap.add_argument("--identity-file", action="append", default=[],
                    help="Additional private identity file; repeatable. Existing SSH config and agent discovery are used automatically.")
    ap.add_argument("--collect-inventory", action="store_true",
                    help="Opt in to a second, authenticated SSH session to collect OS, sshd -T, and filesystem snapshots. This stage uses normal host-key verification and is not needed for server PQ KEX assessment.")
    ap.add_argument("--interactive-auth", action="store_true",
                    help="For --collect-inventory only: allow OpenSSH to prompt securely for a password/keyboard-interactive response on the terminal. Credentials are not stored.")
    a=ap.parse_args()
    if (a.interactive_auth or a.trust_on_first_use or a.identity_file) and not a.collect_inventory:
        ap.error("--interactive-auth, --trust-on-first-use, and --identity-file require --collect-inventory; the default transport-only PQC scan does not authenticate")
    hosts=list(a.host or [])
    if a.inventory:
        hosts.extend(x.strip() for x in Path(a.inventory).read_text(encoding="utf-8").splitlines()
                     if x.strip() and not x.lstrip().startswith("#"))
    hosts=list(dict.fromkeys(hosts))
    if not hosts: ap.error("specify --host or --inventory")
    local=local_capabilities()
    print(f"[+] Scanner client capabilities recorded separately: {len(local['kex'])} KEX and {len(local['sig'])} signature algorithms",file=sys.stderr)
    reports=[]
    for host in hosts:
        print(f"[+] Auditing {host} ...",file=sys.stderr)
        report = audit_host(host,a.connect_timeout,local,
                            tofu_file=a.tofu_known_hosts if a.trust_on_first_use else None,
                            legacy_compat=a.legacy_compat,
                            connect_address=a.connect_address,
                            identity_files=a.identity_file,
                            interactive_auth=a.interactive_auth,
                            collect_inventory=a.collect_inventory)
        reports.append(report)
        if not a.collect_inventory and report.get("transport_status") in ("ASSESSED", "ASSESSED_SERVER_PROPOSAL_ONLY", "ASSESSED_NEGOTIATED_ONLY"):
            print(f"[+] {host}: server transport assessed; no host-key trust or authentication used", file=sys.stderr)
        if report.get("connection_status") != "OK":
            if report.get("transport_status") in ("ASSESSED", "ASSESSED_SERVER_PROPOSAL_ONLY", "ASSESSED_NEGOTIATED_ONLY", "ASSESSED_FROM_AUTHENTICATED_SESSION"):
                print(f"[~] {host}: server transport assessed; remote inventory {report.get('inventory_connection_status', 'BLOCKED')} ({report.get('failure_category', 'SSH_ERROR')})", file=sys.stderr)
            else:
                print(f"[!] {host}: transport assessment incomplete ({report.get('failure_category', 'SSH_ERROR')})", file=sys.stderr)
            if report.get("resolved_addresses"):
                print(f"    DNS addresses: {', '.join(report['resolved_addresses'])}", file=sys.stderr)
            if report.get("connected_peer_ip"):
                print(f"    Peer IP selected by SSH: {report['connected_peer_ip']}", file=sys.stderr)
            if report.get("negotiated_kex") not in (None, "", "NOT_OBSERVED"):
                print(f"    Negotiated KEX: {report['negotiated_kex']}", file=sys.stderr)
                print(f"    Host-key algorithm: {report.get('negotiated_hostkey_algorithm', 'NOT_OBSERVED')}", file=sys.stderr)
            auth = report.get("auth_discovery", {})
            if auth:
                print(f"    Auth discovery: agent={auth.get('agent_status')}, agent_keys={auth.get('agent_key_count')}, usable_key_files={len(auth.get('usable_unencrypted_identity_files', []))}, encrypted/unreadable={len(auth.get('encrypted_or_unreadable_identity_files', []))}", file=sys.stderr)
                for note in auth.get("discovery_notes", []):
                    print(f"    Auth note: {note}", file=sys.stderr)
    cols=["destination","transport_status","inventory_connection_status","failure_category","hostname","os","sshd_version",
      "server_pqc_kex_status","server_advertised_pq_kex_algorithms","client_local_mlkem_support",
      "server_protocol_version","server_protocol_label","negotiated_cipher_client_to_server","negotiated_cipher_server_to_client",
      "negotiated_cipher_strength","server_ciphers_client_to_server","server_ciphers_server_to_client",
      "negotiated_kex","authenticated_method","user_auth_signature","legacy_ssh_rsa_sha1_permitted",
      "kex_compliance","overall_policy_severity","policy_findings","end_to_end_pqc_status","cnsa_2_0_readiness","inventory_coverage"]
    print("\nSSH PQC COMPLIANCE TABLE\n"+"="*130)
    print(" | ".join(cols))
    for r in reports:
        display=[]
        for c in cols:
            value=r.get(c,"")
            if isinstance(value,list):
                if c=="policy_findings":
                    value="; ".join(f"{x.get('severity')}: {x.get('title')}" for x in value)
                else:
                    value=",".join(map(str,value))
            elif isinstance(value,dict):
                value=json.dumps(value,ensure_ascii=False)
            display.append(str(value))
        print(" | ".join(display))
    sm=summary(reports); print("\nFLEET SUMMARY\n"+json.dumps(sm,indent=2))
    if a.csv:
        with open(a.csv,"w",newline="",encoding="utf-8") as f:
            w=csv.DictWriter(f,fieldnames=cols,extrasaction="ignore");w.writeheader()
            for r in reports:
                row=dict(r)
                for k in ("server_advertised_pq_kex_algorithms","host_key_types","authorized_key_types","rsa_key_sizes_bits","server_ciphers_client_to_server","server_ciphers_server_to_client"): row[k]=",".join(map(str,row.get(k,[])))
                row["policy_findings"]=json.dumps(row.get("policy_findings",[]),ensure_ascii=False)
                w.writerow(row)
        print(f"[+] CSV written: {a.csv}",file=sys.stderr)
    out_dir = Path(a.output_dir).expanduser()
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = Path(a.json).expanduser() if a.json else out_dir / f"ssh-pqc-fleet-v{VERSION.replace('.', '')}.json"
    html_path = Path(a.html).expanduser() if a.html else out_dir / f"ssh-pqc-fleet-v{VERSION.replace('.', '')}.html"
    json_path.parent.mkdir(parents=True, exist_ok=True)
    html_path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(json_path, json.dumps({"summary":sm,"hosts":reports},indent=2))
    # Build the complete dashboard in memory, then atomically replace one fleet HTML.
    fd, html_tmp_name = tempfile.mkstemp(prefix=f".{html_path.name}.", suffix=".tmp", dir=str(html_path.parent))
    os.close(fd)
    html_tmp = Path(html_tmp_name)
    try:
        write_html(reports, html_tmp)
        os.replace(html_tmp, html_path)
    except Exception:
        try: html_tmp.unlink()
        except OSError: pass
        raise
    print(f"[+] Fleet JSON written: {json_path}",file=sys.stderr)
    print(f"[+] Fleet HTML dashboard written: {html_path}",file=sys.stderr)
    # Exit success when the primary server-side transport assessment ran for all
    # targets. Inventory failures are separately represented in the report.
    return 0 if all(r.get("transport_status") in ("ASSESSED", "ASSESSED_SERVER_PROPOSAL_ONLY", "ASSESSED_NEGOTIATED_ONLY", "ASSESSED_FROM_AUTHENTICATED_SESSION") for r in reports) else 2

if __name__=="__main__":
    raise SystemExit(main())
