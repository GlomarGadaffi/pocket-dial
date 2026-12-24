#!/usr/bin/env python3
"""CI gate for THREAT_MODEL.md T-8: every ESP TLS client config must verify certs.

sdkconfig.defaults enables CONFIG_ESP_TLS_SKIP_SERVER_CERT_VERIFY=y so that
SmtpClient's opt-in LAN-relay toggle can work. That turns a forgotten
crt_bundle_attach into a silent, unverified connection.

The rule is an allowlist: code this script does not recognise fails.
  1. A config type may appear only as a plain local, `esp_xxx_config_t name = {`
     or `esp_xxx_config_t name;`. A reference, pointer, member, return type,
     `auto`, compound literal or second declarator fails.
  2. Each config must set its own verifier, unconditionally, in the block that
     declares it, with no preprocessor conditional and no other use of the
     config in between: crt_bundle_attach = esp_crt_bundle_attach, or a CA field of
     that type set to something that cannot be null.
  3. skip_common_name, skip_cert_common_name_check and use_global_ca_store may
     not appear at all.
  4. The one exception is SmtpClient.cpp, whose config must be followed by
     exactly the if / else if / else in SMTP_SHAPE.

Usage:
    python3 tools/ci/check_tls_cert_verify.py --selftest
    python3 tools/ci/check_tls_cert_verify.py [--root DIR] [--min-sites N]
"""
import argparse
import os
import re
import sys

# Config type -> its CA fields. esp_https_ota_config_t has no TLS field: it
# points at an esp_http_client_config_t, which is checked where it is declared.
CA_FIELDS = {
    "esp_http_client_config_t": ("cert_pem", "cert_der"),
    "esp_websocket_client_config_t": ("cert_pem",),
    "esp_tls_cfg_t": ("cacert_buf", "cacert_pem_buf"),
    "esp_tls_cfg": ("cacert_buf", "cacert_pem_buf"),   # the struct tag
}
TYPE_RE = re.compile(r"\b(" + "|".join(CA_FIELDS) + r")\b")
DECL_RE = re.compile(r"\s+([A-Za-z_]\w*)\s*(;|=\s*\{|\{)")
BANNED_RE = re.compile(
    r"\b(skip_common_name|skip_cert_common_name_check|use_global_ca_store)\b")
SMTP_FILE = "src/Helpers/SmtpClient.cpp"
SMTP_SHAPE = re.compile(
    r"if\s*\(\s*_insecureSkipVerify\s*\)\s*\{\s*(?P<v>\w+)\.skip_common_name\s*=\s*true\s*;\s*\}"
    r"\s*else\s+if\s*\(\s*!\s*_caCertPem\.empty\(\)\s*\)\s*\{"
    r"\s*(?P=v)\.cacert_buf\s*=\s*reinterpret_cast<const unsigned char\*>\(_caCertPem\.c_str\(\)\)\s*;"
    r"\s*(?P=v)\.cacert_bytes\s*=[^;{}]*;\s*\}"
    r"\s*else\s*\{\s*(?P=v)\.crt_bundle_attach\s*=\s*esp_crt_bundle_attach\s*;\s*\}")
SOURCE_EXTS = (".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".inc", ".ipp")
SCAN_DIRS = ("src", "main", "components")
LEX_RE = re.compile(
    r'(?P<raw>\b(?:u8|[uUL])?R"(?P<d>[^()\\\s]{0,16})\(.*?\)(?P=d)")'
    r"|(?P<com>//(?:\\\r?\n|[^\n])*|/\*.*?\*/)"
    r"|(?P<num>\b\d(?:'?[\w.])*)"
    r"|(?P<lit>\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*')", re.S)


def strip_comments_and_literals(src):
    """Blank comments and literal contents, keeping every offset and newline."""
    def blank(m):
        t = m.group(0)
        if m.group("num"):
            return t
        body = re.sub(r"[^\n]", " ", t)
        return body if m.group("com") else '"' + body[1:-1] + '"'
    return LEX_RE.sub(blank, src)


def _block_end(text, pos):
    """Offset of the brace that closes the block containing pos."""
    depth = 0
    for i in range(pos, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth < 0:
                return i
    return len(text)


def _same_level(block):
    """block with nested {...} and #if...#endif regions blanked."""
    out, depth, cond = [], 0, 0
    for line in block.splitlines(True):
        d = re.match(r"\s*#\s*(\w+)", line)
        if d:
            cond += d.group(1) in ("if", "ifdef", "ifndef")
            cond = max(0, cond - (d.group(1) == "endif"))
            out.append("\n")
            continue
        for ch in line:
            if ch == "{":
                depth += 1
            if ch == "}":
                depth -= 1   # the outermost } stays: it ends the statement before it
            keep = depth == 0 and cond <= 0
            out.append(ch if keep or ch == "\n" else " ")
    return "".join(out)


def _verifier_ok(field, rhs, ca_fields):
    rhs = rhs.strip()
    if field == "crt_bundle_attach":
        return rhs == "esp_crt_bundle_attach"
    # A named PEM constant or buffer. Anything with an operator or a null could be null.
    return (field in ca_fields and re.fullmatch(r"[A-Za-z_]\w*", rhs) is not None
            and rhs not in ("nullptr", "NULL", "false"))


def _check_site(rel, typ, clean, m):
    """(allowed skip span or None, error or None) for the config type at m."""
    d = DECL_RE.match(clean, m.end())
    before = clean[:m.start()].rstrip()
    if not d or (before and before[-1] not in ";{}" and not before.splitlines()[-1].lstrip().startswith("#")):
        return None, (f"{typ} is not a plain local declaration; this gate cannot follow references, "
                      "pointers, members or helpers. Declare and verify it in one function")
    var, ca = d.group(1), CA_FIELDS[typ]
    end = _block_end(clean, d.end(2) if d.group(2) == ";" else d.end(2) - 1)
    if d.group(2) != ";":
        close = _block_end(clean, d.end(2))
        init = _same_level(clean[d.end(2):close])
        rest = clean[close + 1:].lstrip()
        if not rest.startswith(";"):
            return None, f"{typ} {var}: declare one config per statement"
        inits = re.findall(r"\.(\w+)\s*=\s*([^,]+)", init)
        body_at = close + 1
    else:
        inits, body_at = [], d.end(2)
    raw = clean[body_at:end]
    fields = "|".join(("crt_bundle_attach",) + ca)
    everywhere = [a.end() for a in re.finditer(
        r"\b" + re.escape(var) + r"\s*\.\s*(?:" + fields + r")\s*=(?!=)", raw)]
    level = re.findall(r"(?:^|[;}])\s*" + re.escape(var) + r"\s*\.\s*(" + fields + r")\s*=(?!=)\s*([^;]+)(?=;)",
                       _same_level(raw))
    if rel == SMTP_FILE:
        s = SMTP_SHAPE.search(clean, body_at, end)
        if s and s.group("v") == var and len(everywhere) == 2:
            return s.span(), None
    # Up to the verifier, only `var.field` and memset(&var, 0, ...) may touch it.
    head = clean[d.end(1):body_at] + raw[:everywhere[0] if everywhere else len(raw)]
    v = re.escape(var)
    early = re.sub(r"\bmemset\s*\(\s*&\s*" + v + r"\s*,\s*0\s*,\s*sizeof\s*\(?\s*" + v + r"\b", "", head)
    if re.search(r"^\s*#\s*(?:if|ifdef|ifndef|elif|else|endif)\b", head, re.M):
        return None, f"{typ} {var}: a preprocessor conditional separates it from its verifier"
    if re.search(r"(?<![.\w>])" + v + r"\b(?!\s*\.)", early):
        return None, f"{typ} {var} is used before its verifier is set"
    if re.search(r"\b(?:auto|decltype)\b[^;{}=]*=\s*&?\s*" + v + r"\b(?!\s*\.)", raw):
        return None, f"{typ} {var} is aliased; this gate cannot follow the alias"
    good = [(f, r) for f, r in inits + level if f == "crt_bundle_attach" or f in ca]
    if good and len(level) == len(everywhere) and all(_verifier_ok(f, r, ca) for f, r in good):
        after = raw[everywhere[-1] if everywhere else 0:]
        wiped = r"\bmemset\s*\(\s*&\s*{0}\b|(?<![.\w>]){0}\s*=(?!=)".format(re.escape(var))
        if not re.search(wiped, after):
            return None, None
    return None, (f"{typ} {var} does not set its own verifier unconditionally (T-8 fail-open). "
                  f"Set {var}.crt_bundle_attach = esp_crt_bundle_attach, or {' / '.join(ca)} to a named PEM, "
                  "in the block that declares it")


def check_text(rel_path, src):
    """Return (verified_count, [error_strings]) for one source file."""
    rel = rel_path.replace("\\", "/")
    clean = strip_comments_and_literals(src)
    errors, verified, allowed = [], 0, []

    def err(pos, msg):
        errors.append(f"{rel}:{clean.count(chr(10), 0, pos) + 1}: {msg}")

    for m in TYPE_RE.finditer(clean):
        span, problem = _check_site(rel, m.group(1), clean, m)
        if problem:
            err(m.start(), problem)
            continue
        verified += 1
        if span:
            allowed.append(span)
    for m in BANNED_RE.finditer(clean):
        if not any(a <= m.start() < b for a, b in allowed):
            err(m.start(), f"{m.group(1)} is not allowed outside SmtpClient.cpp's opt-in branch")
    return verified, errors


def check_tree(root, min_sites=5):
    total, all_errors = 0, []
    for top in SCAN_DIRS:
        for dp, _, fns in os.walk(os.path.join(root, top)):
            for fn in sorted(fns):
                if not fn.endswith(SOURCE_EXTS):
                    continue
                full = os.path.join(dp, fn)
                with open(full, encoding="utf-8", errors="replace") as f:
                    v, errs = check_text(os.path.relpath(full, root), f.read())
                total += v
                all_errors.extend(errs)
    if total < min_sites:
        all_errors.append(
            f"fail-closed: found only {total} verified TLS config site(s), expected >= {min_sites}")
    return total, all_errors


def selftest():
    good = "void f() { esp_tls_cfg_t c = {}; c.crt_bundle_attach = esp_crt_bundle_attach; }"
    bad = "void f() { esp_tls_cfg_t c = {}; c.timeout_ms = 1; }"
    if check_text("src/A.cpp", good) != (1, []) or not check_text("src/A.cpp", bad)[1]:
        print("TLS CERT VERIFY SELFTEST: FAIL", file=sys.stderr)
        return 1
    print("TLS CERT VERIFY SELFTEST: PASS")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--root", default=os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
    ap.add_argument("--min-sites", type=int, default=5)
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
