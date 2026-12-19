# tls-cert-auditor

![CI](https://github.com/shadman1996/tls-cert-auditor/actions/workflows/ci.yml/badge.svg)

Zero-dependency Python auditor for **TLS versions**, **certificate expiration**, **weak cipher suites**, **SAN/hostname mismatches**, and **chain/self-signed issues**, outputting **A+–F** grades and remediation guidance.

## Quickstart

```bash
# Offline JSON snapshot mode
python tls_cert_auditor.py --input-json samples/legacy-cert.json

# Live TLS socket mode
python tls_cert_auditor.py github.com --port 443 --fail-below B
```

## Run Tests

```bash
python -m unittest discover -v
```

## License

MIT
