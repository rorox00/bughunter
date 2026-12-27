# engine/verify/base.py
"""Verifier result type + shared HTTP-oracle helpers for the verify layer.

A verifier takes a candidate/finding dict and returns a VerifyResult with one of
three statuses:

  confirmed  the bug was PROVEN by a deterministic check. Safe to report.
  rejected   the check ran and the bug did NOT reproduce. Drop it even if the
             model claimed it — this is how we cut false positives.
  skipped    the check could not run (missing input, tool absent, no URL, out of
             scope). Fall back to the model's judgment; never silently drop.

`fetch()` routes every verifier request through `transport.ScopedSession`, so the
scope gate, read-only method guard, redirect re-check and UA/rate rules apply to
verification exactly as they do to hunting — safety stays in code. Pure helpers
(result type, set_param, timing math) are offline-tested; fetch is not exercised
in the self-test (no network).
"""
from __future__ import annotations

import os
import re
import sys
from dataclasses import dataclass, field, asdict
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode, quote

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # engine/

CONFIRMED = "confirmed"
REJECTED = "rejected"
SKIPPED = "skipped"

_URL_RE = re.compile(r"https?://[^\s'\"<>\\]+")


@dataclass
class VerifyResult:
    vuln_class: str
    status: str
    note: str = ""
    evidence: str = ""
    extra: dict = field(default_factory=dict)

    def ok(self) -> bool:
        return self.status == CONFIRMED

    def to_dict(self) -> dict:
        return asdict(self)


def _mk(status, vuln_class, note, evidence="", trace=None, **extra):
    if trace is not None:
        extra["trace"] = [t.to_dict() if hasattr(t, "to_dict") else t for t in trace]
    return VerifyResult(vuln_class, status, note, evidence, dict(extra))


def confirmed(vuln_class, note, evidence="", trace=None, **extra):
    return _mk(CONFIRMED, vuln_class, note, evidence, trace, **extra)


def rejected(vuln_class, note, evidence="", trace=None, **extra):
    return _mk(REJECTED, vuln_class, note, evidence, trace, **extra)


def skipped(vuln_class, note, trace=None, **extra):
    return _mk(SKIPPED, vuln_class, note, "", trace, **extra)


# --- finding introspection ------------------------------------------------

def finding_url(finding: dict):
    """Best-effort extraction of a testable URL from a finding or candidate."""
    u = (finding.get("url") or "").strip()
    if u.startswith("http://") or u.startswith("https://"):
        return u
    for key in ("request", "curl", "where", "evidence"):
        m = _URL_RE.search(str(finding.get(key, "")))
        if m:
            return m.group(0)
    return None


def finding_params(finding: dict):
    if finding.get("params"):
        return [p for p in finding["params"] if p]
    if finding.get("param"):
        return [finding["param"]]
    return []


# --- URL helpers ----------------------------------------------------------

def set_param(url: str, param: str, value: str) -> str:
    """Return `url` with query `param` set to `value` (added if absent)."""
    if not param:
        return url
    s = urlsplit(url)
    pairs = parse_qsl(s.query, keep_blank_values=True)
    if any(k == param for k, _ in pairs):
        pairs = [(k, value if k == param else v) for k, v in pairs]
    else:
        pairs = pairs + [(param, value)]
    return urlunsplit((s.scheme, s.netloc, s.path,
                       urlencode(pairs, quote_via=quote), s.fragment))


# --- HTTP exchange (trace record) + scoped fetch --------------------------

@dataclass
class HttpExchange:
    method: str
    url: str
    final_url: str
    status: int
    blocked: bool
    elapsed_ms: int
    resp_headers: dict = field(default_factory=dict)
    redirect_chain: list = field(default_factory=list)
    note: str = ""

    def to_dict(self):
        return asdict(self)


def fetch(url, scope, headers=None, method="GET", session=None, note=""):
    """Issue ONE scope-gated request via transport.ScopedSession.

    Returns (HttpExchange, body_str). A scope/method block comes back as an
    HttpExchange with blocked=True (status 403) and an empty body — the caller
    treats that as "could not test", not as a result. `scope` is required: a
    verifier with no scope must skip before calling fetch."""
    if scope is None:
        raise ValueError("fetch requires a scope (safety gate)")
    import transport  # lazy: keeps base import-safe and offline
    sess = transport.ScopedSession(scope, log=lambda *a, **k: None)
    txn = sess.request(method, url, headers=headers, session=session)
    ex = HttpExchange(
        method=method, url=url, final_url=txn.get("final_url", url),
        status=int(txn.get("status", 0)), blocked=bool(txn.get("blocked")),
        elapsed_ms=int(txn.get("elapsed_ms", 0)),
        resp_headers=txn.get("resp_headers", {}) or {},
        redirect_chain=txn.get("redirect_chain", []) or [], note=note)
    body = txn.get("resp_body", "") or ""
    if isinstance(body, bytes):
        body = body.decode("utf-8", "replace")
    return ex, body


# --- timing math (for the SQLi time-based oracle) -------------------------

def distributions_separated(baseline_ms, sleep_ms, min_delta_ms):
    """True iff the sleep samples are CLEANLY separated from the baseline:
    every sleep sample slower than every baseline sample, and the median gap is
    at least `min_delta_ms`. Fully-separated distributions over repeated trials
    are what make time-based SQLi an oracle rather than a jitter guess."""
    if not baseline_ms or not sleep_ms:
        return False
    from statistics import median
    if min(sleep_ms) <= max(baseline_ms):
        return False
    return (median(sleep_ms) - median(baseline_ms)) >= min_delta_ms


def _selftest():
    r = confirmed("xss", "canary fired", "alert on q", trace=[HttpExchange("GET","u","u",200,False,5)])
    assert r.ok() and r.to_dict()["extra"]["trace"][0]["status"] == 200
    assert not rejected("xss", "no exec").ok()
    assert skipped("xss", "no browser").status == SKIPPED

    assert finding_url({"url": "https://a.test/x"}) == "https://a.test/x"
    assert finding_url({"request": "curl 'https://a.test/s?q=1'"}) == "https://a.test/s?q=1"
    assert finding_url({"request": "no url"}) is None
    assert finding_params({"params": ["q", "r"]}) == ["q", "r"]
    assert finding_params({"param": "q"}) == ["q"]

    # set_param: replace existing, add missing, url-encode payloads
    assert set_param("https://a.test/s?q=1&r=2", "q", "X").count("r=2") == 1
    s = urlsplit(set_param("https://a.test/s?q=1", "q", '"><svg>'))
    assert dict(parse_qsl(s.query))["q"] == '"><svg>'
    assert "n=Z" in set_param("https://a.test/s?a=1", "n", "Z")
    assert set_param("https://a.test/s", "", "x") == "https://a.test/s"

    # timing oracle
    assert distributions_separated([100, 120, 110], [5100, 5200, 5050], 4000)
    assert not distributions_separated([100, 5200], [5100, 150], 4000)   # overlap
    assert not distributions_separated([100], [900], 4000)               # gap too small
    assert not distributions_separated([], [5000], 4000)

    print("base.py self-test: PASS")


if __name__ == "__main__":
    _selftest()
