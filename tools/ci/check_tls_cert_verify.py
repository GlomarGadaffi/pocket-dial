#!/usr/bin/env python3
"""CI gate for THREAT_MODEL.md T-8: every ESP TLS client config must verify certs.

sdkconfig.defaults enables CONFIG_ESP_TLS_INSECURE=y and
CONFIG_ESP_TLS_SKIP_SERVER_CERT_VERIFY=y so SmtpClient's opt-in LAN-relay toggle
can work. That turns any omitted crt_bundle_attach / cacert_buf into a silent,
fail-open TLS connection. This script fails closed if any TLS client config in
src/ or main/ forgets explicit verification, nulls it out, sets
skip_common_name outside SmtpClient.cpp, or uses use_global_ca_store without a
configured store.

Usage:
    python3 tools/ci/check_tls_cert_verify.py --selftest
    python3 tools/ci/check_tls_cert_verify.py [--root DIR] [--min-sites N]
"""
import argparse
import os
import re
import sys

TLS_CONFIG_TYPES = (
    "esp_http_client_config_t",
    "esp_websocket_client_config_t",
    "esp_https_ota_config_t",
    "esp_tls_cfg_t",
)
TYPE_DECL_RE = re.compile(
    r"\b(" + "|".join(TLS_CONFIG_TYPES) + r")\s+([A-Za-z_]\w*)\s*(?:=|;|\{)"
)
ALLOWLIST_SKIP_VERIFY = {"src/Helpers/SmtpClient.cpp"}
SOURCE_EXTS = (".c", ".cpp", ".h", ".hpp")


def strip_comments_and_literals(src):
    """Blank comments and string/char literals while preserving newlines."""
    out = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            while i < n and src[i] != "\n":
                out.append(" ")
                i += 1
        elif c == "/" and nxt == "*":
            while i < n and not (src[i] == "*" and i + 1 < n and src[i + 1] == "/"):
                out.append("\n" if src[i] == "\n" else " ")
                i += 1
            out.append("  ")
            i += 2
        elif c in "\"'":
            q = c
            out.append(q)
            i += 1
            while i < n and src[i] != q:
                if src[i] == "\\":
                    out.append("\n" if (i + 1 < n and src[i + 1] == "\n") else " ")
                    i += 1
                    if i < n:
                        out.append("\n" if src[i] == "\n" else " ")
                        i += 1
                else:
                    out.append("\n" if src[i] == "\n" else " ")
                    i += 1
            if i < n:
                out.append(q)
                i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _enclosing_scope(text, pos):
    """Return (start, end) of the enclosing function body, skipping namespace blocks."""
    stack = []
    pairs = []
    for i, ch in enumerate(text):
        if ch == "{":
            stack.append(i)
        elif ch == "}" and stack:
            s = stack.pop()
            if s < pos < i:
                pairs.append((s, i))
    # Sort outermost to innermost; pick the outermost block that is NOT a
    # namespace / extern "C" wrapper.
    for s, e in sorted(pairs, key=lambda p: p[0]):
        prefix = text[max(0, s - 80):s].rstrip()
        if re.search(r"\bnamespace(?:\s+[A-Za-z_]\w*)?\s*$", prefix):
            continue
        if re.search(r'\bextern\s+"C"\s*$', prefix):
            continue
        return s, e + 1
    return 0, len(text)


def _is_null_rhs(rhs):
    return re.fullmatch(r"(?:nullptr|NULL|0)", rhs.strip()) is not None


def check_text(rel_path, src):
    """Return (verified_count, [error_strings]) for one source file."""
    rel = rel_path.replace("\\", "/")
    clean = strip_comments_and_literals(src)
    errors = []
    verified = 0
    seen_vars = set()

    for m in TYPE_DECL_RE.finditer(clean):
        typ, var = m.group(1), m.group(2)
        s, e = _enclosing_scope(clean, m.start())
        key = (s, var)
        if key in seen_vars:
            continue
        seen_vars.add(key)
        scope = clean[s:e]
        line = clean.count("\n", 0, m.start()) + 1

        assign_re = re.compile(
            r"(?:\b" + re.escape(var) + r"\s*\.|\.)(crt_bundle_attach|cacert_buf|use_global_ca_store|skip_common_name)\s*=\s*([^;,\n}]+)"
        )
        has_bundle = False
        has_cacert = False
        has_skip_cn = False
        has_global_store = False

        for am in assign_re.finditer(scope):
            field, rhs = am.group(1), am.group(2).strip()
            if field == "crt_bundle_attach":
                if _is_null_rhs(rhs):
                    errors.append(f"{rel}:{line}: {typ} {var} sets crt_bundle_attach to null")
                else:
                    has_bundle = True
            elif field == "cacert_buf":
                if _is_null_rhs(rhs):
                    errors.append(f"{rel}:{line}: {typ} {var} sets cacert_buf to null")
                else:
                    has_cacert = True
            elif field == "use_global_ca_store" and rhs == "true":
                has_global_store = True
            elif field == "skip_common_name" and rhs == "true":
                has_skip_cn = True

        if has_global_store:
            errors.append(f"{rel}:{line}: {typ} {var} uses use_global_ca_store=true without a verified store")

        if has_skip_cn:
            if rel not in ALLOWLIST_SKIP_VERIFY:
                errors.append(f"{rel}:{line}: {typ} {var} sets skip_common_name=true outside allowlist")
            elif "if (_insecureSkipVerify)" not in scope and "if(_insecureSkipVerify)" not in scope:
                errors.append(f"{rel}:{line}: {typ} {var} sets skip_common_name=true without explicit _insecureSkipVerify guard")
            elif not (has_bundle and has_cacert):
                errors.append(f"{rel}:{line}: {typ} {var} allowlisted skip_common_name must keep both cacert_buf and crt_bundle_attach else branches")

        if not (has_bundle or has_cacert):
            errors.append(f"{rel}:{line}: {typ} {var} omits both crt_bundle_attach and cacert_buf (T-8 fail-open)")
        else:
            verified += 1

    return verified, errors


def check_tree(root, min_sites=4):
    total_verified = 0
    all_errors = []
    for top in ("src", "main"):
        base = os.path.join(root, top)
        if not os.path.isdir(base):
            continue
        for dp, _, fns in os.walk(base):
            for fn in sorted(fns):
                if not fn.endswith(SOURCE_EXTS):
                    continue
                full = os.path.join(dp, fn)
                rel = os.path.relpath(full, root).replace("\\", "/")
                with open(full, encoding="utf-8", errors="replace") as f:
                    v, errs = check_text(rel, f.read())
                total_verified += v
                all_errors.extend(errs)
    if total_verified < min_sites:
        all_errors.append(
            f"fail-closed: found only {total_verified} verified TLS config site(s), expected >= {min_sites}"
        )
    return total_verified, all_errors


def selftest():
    ok_src = """
    void f() {
        esp_http_client_config_t cfg = {};
        cfg.url = "https://example.com";
        cfg.crt_bundle_attach = esp_crt_bundle_attach;
    }
    """
    v, e = check_text("src/Foo.cpp", ok_src)
    assert v == 1 and not e, (v, e)

    missing = """
    void f() {
        esp_http_client_config_t cfg = {};
        cfg.url = "https://example.com";
    }
    """
    v, e = check_text("src/Foo.cpp", missing)
    assert v == 0 and any("omits both" in x for x in e), (v, e)

    commented = """
    void f() {
        esp_websocket_client_config_t cfg = {};
        // cfg.crt_bundle_attach = esp_crt_bundle_attach;
    }
    """
    v, e = check_text("src/Foo.cpp", commented)
    assert v == 0 and any("omits both" in x for x in e), (v, e)

    nulled = """
    void f() {
        esp_tls_cfg_t cfg = {};
        cfg.crt_bundle_attach = nullptr;
    }
    """
    v, e = check_text("src/Foo.cpp", nulled)
    assert v == 0 and any("null" in x for x in e), (v, e)

    skip_bad = """
    void f() {
        esp_tls_cfg_t cfg = {};
        cfg.skip_common_name = true;
        cfg.crt_bundle_attach = esp_crt_bundle_attach;
    }
    """
    v, e = check_text("src/Other.cpp", skip_bad)
    assert any("outside allowlist" in x for x in e), (v, e)

    skip_ok = """
    void f() {
        esp_tls_cfg_t cfg = {};
        if (_insecureSkipVerify) {
            cfg.skip_common_name = true;
        } else if (!_caCertPem.empty()) {
            cfg.cacert_buf = p;
        } else {
            cfg.crt_bundle_attach = esp_crt_bundle_attach;
        }
    }
    """
    v, e = check_text("src/Helpers/SmtpClient.cpp", skip_ok)
    assert v == 1 and not e, (v, e)

    print("TLS CERT VERIFY SELFTEST: PASS")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--root", default=os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
    ap.add_argument("--min-sites", type=int, default=4)
    args = ap.parse_args(argv)
    if args.selftest:
        return selftest()
    total, errors = check_tree(args.root, args.min_sites)
    for err in errors:
        print(f"::error::{err}", file=sys.stderr)
    if errors:
        return 1
    print(f"TLS CERT VERIFY CHECK: PASS ({total} verified TLS config sites)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
