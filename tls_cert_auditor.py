#!/usr/bin/env python3
"""Zero-dependency TLS/SSL certificate, cipher, and chain auditor."""

from __future__ import annotations

import argparse
import datetime as dt
import fnmatch
import json
import socket
import ssl
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional

WEAK_CIPHER_TOKENS = ("RC4", "DES", "3DES", "MD5", "NULL", "EXPORT", "ANON", "CBC")
DEPRECATED_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}


@dataclass
class TLSFinding:
    rule_id: str
    severity: str
    message: str
    remediation: str


def _matches_hostname(hostname: str, names: List[str]) -> bool:
    host = hostname.lower().rstrip(".")
    for name in names:
        pattern = name.lower().rstrip(".")
        if host == pattern:
            return True
        if pattern.startswith("*.") and "." in host:
            if fnmatch.fnmatch(host, pattern) and host.count(".") == pattern.count("."):
                return True
    return False


def _parse_iso_date(value: Optional[str]) -> Optional[dt.datetime]:
    if not value:
        return None
    val = value.strip()
    if val.endswith("Z"):
        val = val[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(val)
    except ValueError:
        for fmt in ("%b %d %H:%M:%S %Y GMT", "%b  %d %H:%M:%S %Y GMT"):
            try:
                return dt.datetime.strptime(value, fmt).replace(tzinfo=dt.timezone.utc)
            except ValueError:
                continue
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=dt.timezone.utc)


def evaluate_tls_metadata(meta: Dict[str, object], now: Optional[dt.datetime] = None) -> Dict[str, object]:
    now = now or dt.datetime.now(dt.timezone.utc)
    findings: List[TLSFinding] = []
    score = 100

    hostname = str(meta.get("hostname", "")).strip()
    protocol = str(meta.get("protocol", "")).strip()
    cipher = str(meta.get("cipher", "")).strip()
    sans = [str(s) for s in (meta.get("sans") or [])]
    subject_cn = str(meta.get("subject_cn", "")).strip()
    issuer_cn = str(meta.get("issuer_cn", "")).strip()
    chain_length = meta.get("chain_length")
    self_signed = bool(meta.get("self_signed", False))
    not_after = _parse_iso_date(str(meta.get("not_after", ""))) if meta.get("not_after") else None

    if protocol in DEPRECATED_PROTOCOLS:
        findings.append(
            TLSFinding(
                rule_id="TLS-001",
                severity="CRITICAL",
                message=f"Deprecated protocol negotiated: {protocol}.",
                remediation="Disable SSLv3/TLS 1.0/TLS 1.1 and enforce TLS 1.2 or TLS 1.3.",
            )
        )
        score -= 40
    elif protocol == "TLSv1.2":
        findings.append(
            TLSFinding(
                rule_id="TLS-001B",
                severity="LOW",
                message="Server negotiated TLSv1.2 instead of TLSv1.3.",
                remediation="Enable TLS 1.3 alongside strong TLS 1.2 AEAD cipher suites.",
            )
        )
        score -= 5
    elif not protocol:
        findings.append(
            TLSFinding(
                rule_id="TLS-001U",
                severity="MEDIUM",
                message="Negotiated TLS protocol version is missing.",
                remediation="Ensure TLS 1.2/1.3 is negotiated and verifiable.",
            )
        )
        score -= 15

    if cipher:
        upper_cipher = cipher.upper()
        matched = [tok for tok in WEAK_CIPHER_TOKENS if tok in upper_cipher]
        if matched:
            findings.append(
                TLSFinding(
                    rule_id="TLS-002",
                    severity="HIGH",
                    message=f"Weak or legacy cipher suite token(s) detected in '{cipher}': {', '.join(matched)}.",
                    remediation="Prefer AEAD suites with forward secrecy (ECDHE + AES-GCM or ChaCha20-Poly1305).",
                )
            )
            score -= 25

    if not_after is None:
        findings.append(
            TLSFinding(
                rule_id="TLS-003U",
                severity="MEDIUM",
                message="Certificate expiration timestamp is missing or unparseable.",
                remediation="Verify certificate validity period (notBefore/notAfter).",
            )
        )
        score -= 15
    else:
        days_left = (not_after - now).days
        if days_left < 0:
            findings.append(
                TLSFinding(
                    rule_id="TLS-003",
                    severity="CRITICAL",
                    message=f"Certificate expired {abs(days_left)} day(s) ago ({not_after.date()}).",
                    remediation="Renew and deploy a valid certificate immediately.",
                )
            )
            score -= 45
        elif days_left <= 30:
            findings.append(
                TLSFinding(
                    rule_id="TLS-004",
                    severity="MEDIUM",
                    message=f"Certificate expires soon ({days_left} day(s) remaining, {not_after.date()}).",
                    remediation="Automate certificate renewal (e.g., ACME) before expiration.",
                )
            )
            score -= 10

    names_to_check = list(sans)
    if subject_cn and subject_cn not in names_to_check:
        names_to_check.append(subject_cn)
    if hostname and names_to_check and not _matches_hostname(hostname, names_to_check):
        findings.append(
            TLSFinding(
                rule_id="TLS-005",
                severity="CRITICAL",
                message=f"Hostname '{hostname}' does not match certificate SANs/CN ({', '.join(names_to_check)}).",
                remediation="Issue a certificate whose Subject Alternative Name (SAN) covers the target hostname.",
            )
        )
        score -= 35

    if self_signed or (subject_cn and issuer_cn and subject_cn == issuer_cn):
        findings.append(
            TLSFinding(
                rule_id="TLS-006",
                severity="HIGH",
                message="Certificate appears to be self-signed.",
                remediation="Use a certificate issued by a publicly trusted Certificate Authority (or internal enterprise CA for private services).",
            )
        )
        score -= 25

    if isinstance(chain_length, int) and chain_length < 2 and not self_signed:
        findings.append(
            TLSFinding(
                rule_id="TLS-007",
                severity="MEDIUM",
                message=f"Incomplete certificate chain reported (chain_length={chain_length}).",
                remediation="Configure the server to serve all required intermediate CA certificates (fullchain).",
            )
        )
        score -= 10

    score = max(0, min(100, score))
    if score >= 97:
        grade = "A+"
    elif score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 55:
        grade = "D"
    else:
        grade = "F"

    return {
        "hostname": hostname,
        "protocol": protocol,
        "cipher": cipher,
        "score": score,
        "grade": grade,
        "findings": [asdict(f) for f in findings],
    }


def fetch_live_tls(hostname: str, port: int = 443, timeout: float = 8.0) -> Dict[str, object]:
    ctx = ssl.create_default_context()
    with socket.create_connection((hostname, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
            cert = ssock.getpeercert() or {}
            cipher_info = ssock.cipher() or ("", "", 0)
            sans = [val for kind, val in cert.get("subjectAltName", ()) if kind == "DNS"]
            subject_dict = dict(x[0] for x in cert.get("subject", ()))
            issuer_dict = dict(x[0] for x in cert.get("issuer", ()))
            subject_cn = subject_dict.get("commonName", "")
            issuer_cn = issuer_dict.get("commonName", "")
            return {
                "hostname": hostname,
                "port": port,
                "protocol": ssock.version() or "",
                "cipher": cipher_info[0],
                "subject_cn": subject_cn,
                "issuer_cn": issuer_cn,
                "sans": sans,
                "not_after": cert.get("notAfter", ""),
                "self_signed": bool(subject_cn and issuer_cn and subject_cn == issuer_cn),
                "chain_length": None,
            }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Audit TLS protocol, cipher suites, certificate expiration, SANs, and chain metadata.")
    parser.add_argument("host", nargs="?", help="Hostname to inspect over live TLS socket.")
    parser.add_argument("--port", type=int, default=443, help="TLS port (default: 443).")
    parser.add_argument("--input-json", type=Path, help="Offline certificate metadata JSON file.")
    parser.add_argument("--fail-below", choices=["A+", "A", "B", "C", "D"], default="C", help="Exit non-zero if grade is worse than this threshold.")
    parser.add_argument("--json", action="store_true", help="Output JSON report.")
    args = parser.parse_args(argv)

    if args.input_json:
        meta = json.loads(args.input_json.read_text(encoding="utf-8"))
    elif args.host:
        meta = fetch_live_tls(args.host, port=args.port)
    else:
        parser.error("Provide a hostname or --input-json.")
        return 2

    report = evaluate_tls_metadata(meta)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"Host: {report['hostname']} | Protocol: {report['protocol']} | Cipher: {report['cipher']}")
        print(f"Grade: {report['grade']} ({report['score']}/100)")
        for f in report["findings"]:
            print(f"  [{f['severity']}] {f['rule_id']}: {f['message']}")
            print(f"    Fix: {f['remediation']}")

    order = {"F": 0, "D": 1, "C": 2, "B": 3, "A": 4, "A+": 5}
    return 1 if order[report["grade"]] < order[args.fail_below] else 0


if __name__ == "__main__":
    sys.exit(main())
