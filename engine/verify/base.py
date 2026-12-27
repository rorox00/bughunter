# engine/verify/base.py
"""Verifier result type + shared helpers for the deterministic verify layer.

A verifier takes a candidate/finding dict and returns a VerifyResult with one of
three statuses:

  confirmed  the bug was PROVEN by a deterministic check (e.g. a canary executed
             in a real browser). Safe to promote to a reported finding.
  rejected   the check ran and the bug did NOT reproduce (reflection without
             execution, server-controlled sink, etc.). Drop it even if the model
             claimed it — this is how we cut false positives.
  skipped    the check could not run (tool not installed, no URL, out of scope).
             Fall back to the model's judgment; never silently drop.

This module is pure stdlib and never touches the network, so it is import-safe
and its self-test is offline.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field, asdict

CONFIRMED = "confirmed"
REJECTED = "rejected"
SKIPPED = "skipped"

_URL_RE = re.compile(r"https?://[^\s'\"<>\\]+")


@dataclass
class VerifyResult:
    vuln_class: str
    status: str                 # CONFIRMED | REJECTED | SKIPPED
    note: str = ""
    evidence: str = ""
    extra: dict = field(default_factory=dict)

    def ok(self) -> bool:
        return self.status == CONFIRMED

    def to_dict(self) -> dict:
        return asdict(self)


def confirmed(vuln_class, note, evidence="", **extra):
    return VerifyResult(vuln_class, CONFIRMED, note, evidence, dict(extra))


def rejected(vuln_class, note, evidence="", **extra):
    return VerifyResult(vuln_class, REJECTED, note, evidence, dict(extra))


def skipped(vuln_class, note, **extra):
    return VerifyResult(vuln_class, SKIPPED, note, "", dict(extra))


def finding_url(finding: dict):
    """Best-effort extraction of a testable URL from a finding or candidate.

    Tries explicit 'url', then the first http(s) URL inside the 'request'/'curl'
    PoC string, then 'where'. Returns None if nothing URL-shaped is present."""
    u = (finding.get("url") or "").strip()
    if u.startswith("http://") or u.startswith("https://"):
        return u
    for key in ("request", "curl", "where", "evidence"):
        blob = str(finding.get(key, ""))
        m = _URL_RE.search(blob)
        if m:
            return m.group(0)
    return None


def finding_params(finding: dict):
    """The parameter name(s) a verifier should target, if the finding names any.
    Empty list means 'let the verifier discover injection points from the URL'."""
    if finding.get("params"):
        return [p for p in finding["params"] if p]
    if finding.get("param"):
        return [finding["param"]]
    return []


def _selftest():
    r = confirmed("xss", "canary fired", "alert on q")
    assert r.ok() and r.status == CONFIRMED
    assert r.to_dict()["vuln_class"] == "xss"
    assert not rejected("xss", "no exec").ok()
    assert skipped("xss", "no browser").status == SKIPPED

    # finding_url precedence + extraction
    assert finding_url({"url": "https://a.test/x"}) == "https://a.test/x"
    got = finding_url({"request": "curl -s -A ua 'https://a.test/s?q=1'"})
    assert got == "https://a.test/s?q=1", got
    assert finding_url({"where": "https://a.test/p"}) == "https://a.test/p"
    assert finding_url({"request": "no url here"}) is None

    # params
    assert finding_params({"params": ["q", "r"]}) == ["q", "r"]
    assert finding_params({"param": "q"}) == ["q"]
    assert finding_params({"param": None}) == []

    print("base.py self-test: PASS")


if __name__ == "__main__":
    _selftest()
