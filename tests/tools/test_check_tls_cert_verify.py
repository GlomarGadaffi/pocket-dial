"""Unit tests for tools/ci/check_tls_cert_verify.py (THREAT_MODEL.md T-8)."""
import os
import sys
import tempfile
import unittest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(REPO, "tools", "ci"))
import check_tls_cert_verify as gate  # noqa: E402


class TestTlsCertVerifyGate(unittest.TestCase):
    def test_selftest_passes(self):
        self.assertEqual(gate.selftest(), 0)

    def test_live_repo_passes(self):
        total, errors = gate.check_tree(REPO, min_sites=4)
        self.assertEqual(errors, [])
        self.assertGreaterEqual(total, 5)

    def test_empty_tree_fails_closed(self):
        with tempfile.TemporaryDirectory() as td:
            os.makedirs(os.path.join(td, "src"))
            total, errors = gate.check_tree(td, min_sites=4)
            self.assertEqual(total, 0)
            self.assertTrue(any("fail-closed" in e for e in errors))

    def test_designated_initializer_bundle_passes(self):
        src = "void f() { esp_http_client_config_t c = { .crt_bundle_attach = esp_crt_bundle_attach }; }\n"
        v, errors = gate.check_text("src/X.cpp", src)
        self.assertEqual((v, errors), (1, []))

    def test_global_ca_store_rejected(self):
        src = "void f() { esp_http_client_config_t c = {}; c.use_global_ca_store = true; }\n"
        v, errors = gate.check_text("src/X.cpp", src)
        self.assertEqual(v, 0)
        self.assertTrue(any("use_global_ca_store" in e for e in errors))


if __name__ == "__main__":
    unittest.main()
