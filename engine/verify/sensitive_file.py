# engine/verify/sensitive_file.py
"""Sensitive-file / info-disclosure verifier — content-pattern oracle.

Confirmed only when the URL returns 200 AND the body actually contains sensitive
content (secret-looking key/value pairs, cloud creds, DB URIs, private keys,
JWTs). A 200 that returns an app shell or a generic page is NOT confirmed — a
reachable path alone is not a disclosure. The matched secret is MASKED in the
evidence (confidentiality: we prove the leak without copying the secret).
"""
from __future__ import annotations

import os
import re
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
sys.path.insert(0, os.path.dirname(_HERE))
import base  # noqa: E402

VULN_CLASS = "sensitive-file"

_DEFAULT_MARKERS = [
    r"AKIA[0-9A-Z]{16}",
    r"(?i)(aws_secret_access_key|aws_access_key_id|db_password|jwt_signing_key|"
    r"secret_key|signing_key|private_key|client_secret|api[_-]?key|passwd|token)"
    r"\s*[:=]\s*\S{6,}",
    r"(?i)(postgres|mysql|mongodb(\+srv)?|redis)://[^\s\"']+:[^\s\"']+@",
    r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
    r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
]


def _mask(s):
    s = s.strip()
    if len(s) <= 10:
        return s[:2] + "***"
    return "%s***%s (len %d)" % (s[:4], s[-2:], len(s))


def _scan(body, markers):
    """Return (pattern, masked_match) for the first marker that hits, else None."""
    for pat in markers:
        m = re.search(pat, body)
        if m:
            return pat, _mask(m.group(0))
    return None


def verify(finding, scope=None, **opts):
    url = base.finding_url(finding)
    if not url:
        return base.skipped(VULN_CLASS, "no url in finding")
    if scope is None:
        return base.skipped(VULN_CLASS, "no scope available")

    markers = finding.get("markers") or _DEFAULT_MARKERS
    ex, body = base.fetch(url, scope, note="sensitive-file probe")
    if ex.blocked:
        return base.skipped(VULN_CLASS, "blocked by scope/method gate", trace=[ex])
    if ex.status != 200:
        return base.rejected(VULN_CLASS, "non-200 response", "status %d" % ex.status, trace=[ex])

    hit = _scan(body, markers)
    if hit:
        pat, masked = hit
        return base.confirmed(VULN_CLASS, "secret-looking content served at 200",
                              "match %s" % masked, trace=[ex], url=url, pattern=pat)
    return base.rejected(VULN_CLASS, "200 but no secret content (reachable != disclosure)",
                         trace=[ex])


def _selftest():
    # detection + masking, offline
    body = 'config: AWS_SECRET_ACCESS_KEY=abcd1234EFGH5678ijkl\nok'
    hit = _scan(body, _DEFAULT_MARKERS)
    assert hit and "***" in hit[1], hit
    jwt = ("jwt=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
           "eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJVabc")
    assert _scan(jwt, _DEFAULT_MARKERS) is not None
    assert _scan("<html>just an app shell</html>", _DEFAULT_MARKERS) is None
    assert _mask("short").endswith("***")
    assert "***" in _mask("AKIA1234567890ABCDEF")
    assert verify({}).status == base.SKIPPED
    assert verify({"url": "https://t/.env"}, scope=None).status == base.SKIPPED
    print("sensitive_file.py self-test: PASS")


if __name__ == "__main__":
    _selftest()
