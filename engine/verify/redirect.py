# engine/verify/redirect.py
"""Open-redirect verifier — deterministic Location oracle.

Confirmed only when the target emits a 3xx whose Location resolves to an
attacker-controlled EXTERNAL host. A reflected `?next=` value that never becomes
a redirect is NOT confirmed (the single most common open-redirect false
positive). We never actually reach the attacker host: transport blocks the
off-scope hop and records it in the redirect chain, which is exactly the proof
we need.
"""
from __future__ import annotations

import os
import sys
from urllib.parse import urljoin, urlparse

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
sys.path.insert(0, os.path.dirname(_HERE))
import base  # noqa: E402

VULN_CLASS = "open-redirect"
_ATTACKER = "evil.example"


def _host_is_attacker(host, attacker):
    host = (host or "").lower()
    attacker = attacker.lower()
    return host == attacker or host.endswith("." + attacker)


def _attacker_in_chain(chain, attacker):
    for hop in chain or []:
        if _host_is_attacker(urlparse(hop.get("to", "")).hostname, attacker):
            return hop.get("to")
    return None


def verify(finding, scope=None, **opts):
    url = base.finding_url(finding)
    if not url:
        return base.skipped(VULN_CLASS, "no url in finding")
    if scope is None:
        return base.skipped(VULN_CLASS, "no scope available")

    param = finding.get("param")
    attacker = str(finding.get("attacker_host") or _ATTACKER)
    payload = str(finding.get("payload") or ("https://%s/" % attacker))
    test_url = base.set_param(url, param, payload) if param else url

    ex, _ = base.fetch(test_url, scope, note="open-redirect probe")
    if ex.blocked and not ex.redirect_chain:
        return base.skipped(VULN_CLASS, "blocked by scope/method gate", trace=[ex])

    # The off-scope redirect target is recorded in the chain even though
    # transport refused to follow it — that IS the open redirect.
    hit = _attacker_in_chain(ex.redirect_chain, attacker)
    if hit:
        return base.confirmed(VULN_CLASS,
                              "3xx Location resolves to attacker host",
                              "redirect -> %s" % hit, trace=[ex],
                              param=param, url=test_url)
    if ex.status in (301, 302, 303, 307, 308):
        loc = ex.resp_headers.get("location")
        if loc and _host_is_attacker(urlparse(urljoin(test_url, loc)).hostname, attacker):
            return base.confirmed(VULN_CLASS, "3xx Location to attacker host",
                                  "Location: %s" % loc, trace=[ex],
                                  param=param, url=test_url)
        return base.rejected(VULN_CLASS,
                             "3xx but Location is not attacker-controlled", trace=[ex])
    return base.rejected(VULN_CLASS,
                         "no redirect to attacker host (reflection != redirect)", trace=[ex])


def _selftest():
    assert _host_is_attacker("evil.example", "evil.example")
    assert _host_is_attacker("a.evil.example", "evil.example")
    assert not _host_is_attacker("evilxexample.com", "evil.example")
    assert not _host_is_attacker("target.com", "evil.example")
    chain = [{"from": "https://t/x", "to": "https://a.evil.example/p", "status": 302}]
    assert _attacker_in_chain(chain, "evil.example") == "https://a.evil.example/p"
    assert _attacker_in_chain([{"to": "https://t/safe"}], "evil.example") is None
    # no-url / no-scope skip without any network
    assert verify({}).status == base.SKIPPED
    assert verify({"url": "https://t/x"}, scope=None).status == base.SKIPPED
    print("redirect.py self-test: PASS")


if __name__ == "__main__":
    _selftest()
