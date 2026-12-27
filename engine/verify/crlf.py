# engine/verify/crlf.py
"""CRLF / header-injection verifier — response-header reflection oracle.

Confirmed when a CRLF-carrying payload injected into a parameter causes our
marker header (or a marker Set-Cookie) to appear in the RESPONSE headers — proof
the app splits attacker input into the response (HTTP response splitting / header
injection). A payload that is merely reflected in the body, or encoded away, is
not confirmed.

Read-only: the payload goes in a query parameter value (GET). The control bytes
are sent raw and the transport layer URL-encodes them once; a vulnerable server
decodes and splits.
"""
from __future__ import annotations

import os
import sys
import uuid

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
sys.path.insert(0, os.path.dirname(_HERE))
import base  # noqa: E402

VULN_CLASS = "crlf"
_MARKER_HEADER = "x-bhx-crlf"


def marker():
    return "bhxcrlf" + uuid.uuid4().hex[:8]


def payloads_for(mk):
    """CRLF payloads carrying `mk`, as (label, value) pairs. Raw control bytes;
    the transport encodes them once."""
    return [
        ("header-inject", "\r\n%s: %s" % (_MARKER_HEADER, mk)),
        ("leading-space", " \r\n%s: %s" % (_MARKER_HEADER, mk)),
        ("set-cookie", "\r\nSet-Cookie: %s=1" % mk),
    ]


def injected(resp_headers, mk):
    """True if our marker landed in a response header or Set-Cookie."""
    headers = {k.lower(): str(v) for k, v in (resp_headers or {}).items()}
    if headers.get(_MARKER_HEADER, "").strip() == mk:
        return True
    return mk in headers.get("set-cookie", "")


def verify(finding, scope=None, **opts):
    url = base.finding_url(finding)
    param = finding.get("param")
    if not url:
        return base.skipped(VULN_CLASS, "no url in finding")
    if not param:
        return base.skipped(VULN_CLASS, "crlf verifier needs a param to inject into")
    if scope is None:
        return base.skipped(VULN_CLASS, "no scope available")

    mk = str(finding.get("marker") or marker())
    trace = []
    for label, value in payloads_for(mk):
        ex, _ = base.fetch(base.set_param(url, param, value), scope,
                           note="crlf probe (%s)" % label)
        trace.append(ex)
        if ex.blocked:
            return base.skipped(VULN_CLASS, "blocked by scope/method gate", trace=trace)
        if injected(ex.resp_headers, mk):
            return base.confirmed(VULN_CLASS,
                                  "injected CRLF produced a marker header in the response",
                                  "vector %s on param %s" % (label, param),
                                  trace=trace, param=param, url=url)
    return base.rejected(VULN_CLASS, "no injected header reflected (not splittable)", trace=trace)


def _selftest():
    mk = "bhxcrlfTEST"
    pls = payloads_for(mk)
    assert len(pls) == 3 and all(mk in v for _, v in pls)
    assert all(v.startswith((" ", "\r")) or "\r\n" in v for _, v in pls)
    # injected() detects header + cookie landings, ignores misses
    assert injected({"X-Bhx-Crlf": mk}, mk)
    assert injected({"Set-Cookie": "%s=1; Path=/" % mk}, mk)
    assert not injected({"x-bhx-crlf": "other"}, mk)
    assert not injected({}, mk)
    # guards (no network)
    assert verify({}).status == base.SKIPPED
    assert verify({"url": "https://t/s?q=1"}).status == base.SKIPPED        # no param
    assert verify({"url": "https://t/s", "param": "q"}, scope=None).status == base.SKIPPED
    print("crlf.py self-test: PASS")


if __name__ == "__main__":
    _selftest()
