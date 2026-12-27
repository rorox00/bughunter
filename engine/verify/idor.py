# engine/verify/idor.py
"""IDOR / BOLA verifier — two-identity cross-tenant differential oracle.

The #1 reason a "confirmed IDOR" comes back N/A is that the tester only read
their OWN data. This verifier refuses to confirm without TWO identities and
proves the cross-tenant read deterministically:

  - attacker identity A requests the VICTIM's object and the victim's unique
    marker (email/id/etc.) IS returned, AND
  - an UNAUTHENTICATED request for the same object does NOT also return it, so a
    plain-public resource cannot masquerade as an access-control break.

Without an attacker identity + a victim marker we cannot prove cross-tenant
access, so we skip rather than emit a false positive. Pairs with
`engine/replay.py` (cross_session / authz_signal), which captures the role
sessions this verifier consumes.
"""
from __future__ import annotations

import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
sys.path.insert(0, os.path.dirname(_HERE))
import base  # noqa: E402

VULN_CLASS = "idor"


def _decide(status_a, marker_in_a, status_c, marker_in_c):
    """Pure decision core (status_a/c = HTTP status; marker_in_* = bool)."""
    if status_a != 200 or not marker_in_a:
        return base.REJECTED, "attacker identity could not read the victim object"
    if status_c == 200 and marker_in_c:
        return base.REJECTED, "resource is public (unauth also returns it) — not access control"
    return base.CONFIRMED, "cross-tenant read: attacker got victim marker; unauth denied"


def verify(finding, scope=None, **opts):
    url = str(finding.get("victim_object_url") or base.finding_url(finding) or "").strip()
    attacker_headers = finding.get("attacker_headers") or finding.get("identity_a")
    victim_marker = finding.get("victim_marker")

    if not url:
        return base.skipped(VULN_CLASS, "no victim_object_url in finding")
    if scope is None:
        return base.skipped(VULN_CLASS, "no scope available")
    if not attacker_headers:
        return base.skipped(VULN_CLASS, "no attacker identity (attacker_headers) provided")
    if not victim_marker:
        return base.skipped(VULN_CLASS, "no victim_marker to prove cross-tenant read")

    ex_a, body_a = base.fetch(url, scope, headers=dict(attacker_headers),
                              note="attacker reads victim object")
    if ex_a.blocked:
        return base.skipped(VULN_CLASS, "blocked by scope/method gate", trace=[ex_a])

    ex_c, body_c = base.fetch(url, scope, note="unauth control")

    status, note = _decide(ex_a.status, str(victim_marker) in body_a,
                           ex_c.status, str(victim_marker) in body_c)
    trace = [ex_a, ex_c]
    if status == base.CONFIRMED:
        return base.confirmed(VULN_CLASS, note, "victim marker returned to attacker identity",
                              trace=trace, url=url)
    return base.rejected(VULN_CLASS, note, trace=trace)


def _selftest():
    # decision truth table
    assert _decide(200, True, 401, False)[0] == base.CONFIRMED
    assert _decide(200, True, 200, True)[0] == base.REJECTED   # public resource
    assert _decide(403, False, 401, False)[0] == base.REJECTED  # attacker can't read
    assert _decide(200, False, 401, False)[0] == base.REJECTED  # no marker
    # input-guard skips, no network
    assert verify({}).status == base.SKIPPED
    assert verify({"url": "https://t/o/1"}, scope=None).status == base.SKIPPED
    assert verify({"url": "https://t/o/1", "attacker_headers": {"Cookie": "a"}},
                  scope=None).status == base.SKIPPED
    print("idor.py self-test: PASS")


if __name__ == "__main__":
    _selftest()
