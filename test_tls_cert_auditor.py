import datetime as dt
import unittest

from tls_cert_auditor import evaluate_tls_metadata


class TestTLSCertAuditor(unittest.TestCase):
    def test_modern_tls13_valid_chain_scores_a_plus(self) -> None:
        now = dt.datetime(2026, 12, 19, tzinfo=dt.timezone.utc)
        report = evaluate_tls_metadata(
            {
                "hostname": "api.example.com",
                "protocol": "TLSv1.3",
                "cipher": "TLS_AES_256_GCM_SHA384",
                "subject_cn": "api.example.com",
                "issuer_cn": "Example Intermediate CA",
                "sans": ["*.example.com"],
                "not_after": "2027-06-01T00:00:00Z",
                "chain_length": 3,
                "self_signed": False,
            },
            now=now,
        )
        self.assertEqual(report["grade"], "A+")
        self.assertEqual(report["findings"], [])

    def test_expiring_soon_and_incomplete_chain(self) -> None:
        now = dt.datetime(2026, 12, 19, tzinfo=dt.timezone.utc)
        report = evaluate_tls_metadata(
            {
                "hostname": "web.example.com",
                "protocol": "TLSv1.2",
                "cipher": "ECDHE-RSA-AES128-GCM-SHA256",
                "subject_cn": "web.example.com",
                "issuer_cn": "Trusted CA",
                "sans": ["web.example.com"],
                "not_after": "2027-01-05T00:00:00Z",
                "chain_length": 1,
                "self_signed": False,
            },
            now=now,
        )
        ids = {f["rule_id"] for f in report["findings"]}
        self.assertIn("TLS-004", ids)
        self.assertIn("TLS-007", ids)

    def test_deprecated_weak_expired_mismatch_self_signed(self) -> None:
        now = dt.datetime(2026, 12, 19, tzinfo=dt.timezone.utc)
        report = evaluate_tls_metadata(
            {
                "hostname": "bank.example.com",
                "protocol": "TLSv1.0",
                "cipher": "AES128-CBC-SHA",
                "subject_cn": "other.example.org",
                "issuer_cn": "other.example.org",
                "sans": ["other.example.org"],
                "not_after": "2025-01-01T00:00:00Z",
                "self_signed": True,
            },
            now=now,
        )
        self.assertEqual(report["grade"], "F")
        ids = {f["rule_id"] for f in report["findings"]}
        for expected in ("TLS-001", "TLS-002", "TLS-003", "TLS-005", "TLS-006"):
            self.assertIn(expected, ids)


if __name__ == "__main__":
    unittest.main()
