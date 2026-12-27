# engine/verify/auth_bypass.py
"""Auth-bypass / forced-browse verifier — anon-vs-protected differential oracle.

Confirmed only when an UNauthenticated request to a privileged path returns 200
AND a caller-supplied `success_marker` (content that must only appear to an
authorized user) is present in the body. Without a success_marker we cannot tell
"bypass" from "public page", so we skip rather than risk a false positive — a
200 alone is never a confirmation.
"""
from __future__ import annotations

import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
sys.path.insert(0, os.path.dirname(_HERE))
import base  # noqa: E402

VULN_CLASS = "auth-bypass"
_LOGIN_SIGNALS = ("please log in", "please sign in", "log in to continue",
                  "unauthorized", "forbidden", "access denied")


def _looks_like_login(body_low):
    return any(sig in body_low for sig in _LOGIN_SIGNALS)


def verify(finding, scope=None, **opts):
    url = base.finding_url(finding)
    if not url:
        return base.skipped(VULN_CLASS, "no url in finding")
    if scope is None:
        return base.skipped(VULN_CLASS, "no scope available")
    marker = finding.get("success_marker")
    if not marker:
        return base.skipped(VULN_CLASS,
                            "no success_marker — cannot deterministically confirm a bypass")

    # Deliberately send NO auth material: this is the unauthenticated attacker.
    ex, body = base.fetch(url, scope, note="anon forced-browse")
    if ex.blocked:
        return base.skipped(VULN_CLASS, "blocked by scope/method gate", trace=[ex])
    if ex.status != 200:
        return base.rejected(VULN_CLASS, "privileged path not reachable anonymously",
                             "status %d" % ex.status, trace=[ex])
    if str(marker) not in body:
        note = ("200 but it is a login/denied page" if _looks_like_login(body.lower())
                else "200 but privileged marker absent")
        return base.rejected(VULN_CLASS, note, trace=[ex])
    return base.confirmed(VULN_CLASS,
                          "privileged content served to an anonymous request",
                          "marker present without auth", trace=[ex], url=url)


def _selftest():
    assert _looks_like_login("you are unauthorized")
    assert not _looks_like_login("welcome admin dashboard")
    assert verify({}).status == base.SKIPPED
    assert verify({"url": "https://t/admin"}, scope=None).status == base.SKIPPED
    # url + scope-less still skips before any fetch; missing marker skips too
    assert verify({"url": "https://t/admin"}, scope=None).status == base.SKIPPED
    print("auth_bypass.py self-test: PASS")


if __name__ == "__main__":
    _selftest()
