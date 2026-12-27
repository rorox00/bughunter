# engine/verify/cors.py
"""CORS misconfiguration verifier — reflected-origin + credentials oracle.

Confirmed when the server reflects an ATTACKER origin in
Access-Control-Allow-Origin (ACAO). The critical case is ACAO == attacker origin
AND Access-Control-Allow-Credentials: true (credentialed cross-origin read). A
wildcard ACAO with credentials is ignored by browsers, so it is NOT confirmed.
A static ACAO that does not reflect our origin is rejected.
"""
from __future__ import annotations

import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
sys.path.insert(0, os.path.dirname(_HERE))
import base  # noqa: E402

VULN_CLASS = "cors"
_ATTACKER_ORIGIN = "https://evil.example"


def _decide(acao, acac, origin):
    """Pure core. acao/acac are the response header values (or ''); origin is
    the attacker Origin we sent. Returns (status, note)."""
    acao = (acao or "").strip()
    acac = (acac or "").strip().lower()
    if acao == origin and acac == "true":
        return base.CONFIRMED, "ACAO reflects attacker origin WITH credentials (account data readable cross-origin)"
    if acao == origin:
        return base.CONFIRMED, "ACAO reflects an arbitrary attacker origin (no credentials)"
    if acao == "*" and acac == "true":
        return base.REJECTED, "ACAO:* with credentials is ignored by browsers — not exploitable"
    if acao == "*":
        return base.REJECTED, "ACAO:* (public data only) — not a finding on its own"
    return base.REJECTED, "ACAO does not reflect the attacker origin"


def verify(finding, scope=None, **opts):
    url = base.finding_url(finding)
    if not url:
        return base.skipped(VULN_CLASS, "no url in finding")
    if scope is None:
        return base.skipped(VULN_CLASS, "no scope available")

    origin = str(finding.get("attacker_origin") or _ATTACKER_ORIGIN)
    ex, _ = base.fetch(url, scope, headers={"Origin": origin}, note="CORS probe")
    if ex.blocked:
        return base.skipped(VULN_CLASS, "blocked by scope/method gate", trace=[ex])

    acao = ex.resp_headers.get("access-control-allow-origin", "")
    acac = ex.resp_headers.get("access-control-allow-credentials", "")
    status, note = _decide(acao, acac, origin)
    ev = "ACAO=%r ACAC=%r (Origin=%s)" % (acao, acac, origin)
    if status == base.CONFIRMED:
        return base.confirmed(VULN_CLASS, note, ev, trace=[ex], url=url)
    return base.rejected(VULN_CLASS, note, ev, trace=[ex])


def _selftest():
    o = "https://evil.example"
    assert _decide(o, "true", o)[0] == base.CONFIRMED
    assert _decide(o, "", o)[0] == base.CONFIRMED
    assert _decide("*", "true", o)[0] == base.REJECTED
    assert _decide("*", "", o)[0] == base.REJECTED
    assert _decide("https://trusted.site", "true", o)[0] == base.REJECTED
    assert verify({}).status == base.SKIPPED
    assert verify({"url": "https://t/api"}, scope=None).status == base.SKIPPED
    print("cors.py self-test: PASS")


if __name__ == "__main__":
    _selftest()
