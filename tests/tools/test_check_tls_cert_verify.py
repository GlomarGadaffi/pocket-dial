"""Unit tests for tools/ci/check_tls_cert_verify.py (THREAT_MODEL.md T-8)."""
import os
import sys
import tempfile
import unittest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(REPO, "tools", "ci"))
import check_tls_cert_verify as gate  # noqa: E402

H = "esp_http_client_config_t"
OK = "a.crt_bundle_attach = esp_crt_bundle_attach;"

# Bodies that connect (or could connect) unverified. Every one must be refused.
UNVERIFIED = {
    "omitted": f"{H} a = {{}}; a.url = u;",
    "commented out": f"{H} a = {{}}; // {OK}\n",
    "null": f"{H} a = {{}}; a.crt_bundle_attach = nullptr;",
    "parenthesised null": f"{H} a = {{}}; a.crt_bundle_attach = (nullptr);",
    "ternary null": f"{H} a = {{}}; a.crt_bundle_attach = v ? esp_crt_bundle_attach : nullptr;",
    "nullable CA": "esp_tls_cfg_t a = {}; a.cacert_buf = pem.empty() ? nullptr : p;",
    "if without else": f"{H} a = {{}}; if (!skip) {{ {OK} }}",
    "if without braces": f"{H} a = {{}}; if (!skip) {OK}",
    "behind #if": f"{H} a = {{}};\n#if CONFIG_X\n{OK}\n#endif\n",
    "second config in the function": f"{H} a = {{}}; {OK} {H} b = {{}}; b.url = u;",
    "same name in an inner block": f"{H} a = {{}}; {OK} {{ {H} a = {{}}; use(&a); }}",
    "cleared later": f"{H} a = {{}}; {OK} if (x) {{ a.crt_bundle_attach = nullptr; }}",
    "wiped by memset": f"{H} a = {{}}; {OK} memset(&a, 0, sizeof(a));",
    "overwritten": f"{H} a = {{}}; {OK} a = other;",
    "else without braces": f"{H} a = {{}}; if (x) {{ a.url = u; }} else {OK}",
    "#if and #else twins": f"\n#if A\n{H} a = {{}};\n#else\n{H} a = {{}}; {OK}\n#endif\n",
    "#if after a stray #endif": f"\n#if A\n{H} a = {{}};\n#endif\n#if B\n{OK}\n#endif\n",
    "used before the verifier": f"{H} a = {{}}; init(&a); {OK}",
    "cleared through an alias": f"{H} a = {{}}; {OK} auto* p = &a; p->crt_bundle_attach = nullptr;",
    "struct tag": "struct esp_tls_cfg a = {}; a.timeout_ms = 1;",
    "two declarators": f"{H} a = {{}}, b = {{}}; {OK}",
    "auto": f"auto a = {H}{{ .url = u }};",
    "compound literal": f"init(&({H}){{ .url = u }});",
    "pointer": f"{H}* a = get(); a->url = u;",
    "hostname check off": f"{H} a = {{}}; {OK} a.skip_cert_common_name_check = true;",
    "hostname check off, 1": f"esp_tls_cfg_t a = {{}}; {OK} a.skip_common_name = 1;",
    "hostname check off, variable": f"esp_tls_cfg_t a = {{}}; {OK} a.skip_common_name = insecure;",
    "global store": f"{H} a = {{}}; a.use_global_ca_store = true;",
    "digit separator before": f"int n = 10'000; {H} a = {{}}; a.url = u;",
    "raw string before": f"auto s = R\"x(Dial \"911 now)x\"; {H} a = {{}}; a.url = u;",
}

VERIFIED = {
    "bundle": f"{H} a = {{}}; {OK}",
    "bundle after an if": f"{H} a = {{}}; if (x) {{ a.url = u; }} {OK}",
    "designated initializer": f"{H} a = {{ .url = u, .crt_bundle_attach = esp_crt_bundle_attach }};",
    "cert_pem": f"{H} a = {{}}; a.cert_pem = kRootPem;",
    "digit separator between": f"{H} a = {{}}; a.timeout_ms = 10'000; {OK}",
    "raw string between": f"{H} a = {{}}; log(R\"x(Dial \"911 now)x\"); {OK}",
    "uninitialised then memset": f"esp_tls_cfg_t a; memset(&a, 0, sizeof(a)); {OK}",
    "https_ota wrapper": f"{H} a = {{}}; {OK} esp_https_ota_config_t o = {{}}; o.http_config = &a;",
    "whole function behind #if": f"\n#if A\n{H} a = {{}}; {OK} init(&a);\n#endif\n",
    "two verified": f"{H} a = {{}}; {OK} {H} b = {{}}; b.crt_bundle_attach = esp_crt_bundle_attach;",
}


def check(body, rel="src/X.cpp"):
    return gate.check_text(rel, "void f() { " + body + " }\n")


class TestTlsCertVerifyGate(unittest.TestCase):
    def test_selftest_passes(self):
        self.assertEqual(gate.selftest(), 0)

    def test_live_repo_passes(self):
        total, errors = gate.check_tree(REPO)
        self.assertEqual(errors, [])
        self.assertGreaterEqual(total, 5)

    def test_unverified_bodies_are_refused(self):
        for name, body in UNVERIFIED.items():
            with self.subTest(name):
                self.assertTrue(check(body)[1], body)

    def test_verified_bodies_pass(self):
        for name, body in VERIFIED.items():
            with self.subTest(name):
                verified, errors = check(body)
                self.assertEqual(errors, [])
                self.assertGreaterEqual(verified, 1)

    def test_config_passed_by_reference_is_refused(self):
        src = "static void g(esp_tls_cfg_t& c) { c.timeout_ms = 1; }\n"
        self.assertTrue(gate.check_text("src/X.cpp", src)[1])

    def test_unverified_sibling_method_is_refused(self):
        src = f"class C {{ void a() {{ {H} a = {{}}; {OK} }} void b() {{ {H} b = {{}}; go(&b); }} }};\n"
        self.assertEqual(len(gate.check_text("src/X.hpp", src)[1]), 1)

    def test_smtp_exception_is_exact(self):
        with open(os.path.join(REPO, gate.SMTP_FILE), encoding="utf-8") as f:
            src = f.read()
        self.assertEqual(gate.check_text(gate.SMTP_FILE, src), (2, []))
        self.assertTrue(gate.check_text("src/Other.cpp", src)[1])
        for old, new in (("if (_insecureSkipVerify)", "if (true)"),
                         ("tlsCfg.crt_bundle_attach = esp_crt_bundle_attach;", ""),
                         ("tlsCfg.timeout_ms", "tlsCfg.skip_common_name = true; tlsCfg.timeout_ms")):
            self.assertIn(old, src)
            self.assertTrue(gate.check_text(gate.SMTP_FILE, src.replace(old, new, 1))[1], new)

    def test_unverified_config_is_seen_anywhere_in_index_html(self):
        """The only raw-string file: code between its parts must stay visible."""
        with open(os.path.join(REPO, "src", "Helpers", "index_html.h"), encoding="utf-8") as f:
            src = f.read()
        ends = [m.end() for m in gate.re.finditer(r'\)html\d*"', src)]
        self.assertGreater(len(ends), 1)
        for at in ends:
            planted = src[:at] + f"\n;void f() {{ {H} a = {{}}; a.url = u; }}\n" + src[at:]
            self.assertTrue(gate.check_text("src/Helpers/index_html.h", planted)[1], at)

    def test_components_are_scanned_and_empty_tree_fails_closed(self):
        with tempfile.TemporaryDirectory() as td:
            os.makedirs(os.path.join(td, "components", "x"))
            self.assertTrue(any("fail-closed" in e for e in gate.check_tree(td)[1]))
            with open(os.path.join(td, "components", "x", "a.cc"), "w", encoding="utf-8") as f:
                f.write(f"void f() {{ {H} a = {{}}; }}\n")
            self.assertTrue(any("a.cc:1" in e for e in gate.check_tree(td)[1]))


if __name__ == "__main__":
    unittest.main()
