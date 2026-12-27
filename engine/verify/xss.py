# engine/verify/xss.py
"""XSS verifier — a real-browser JS-execution oracle.

Reflection is not execution. This verifier drives dom_xss_harness, which loads a
uniquely-tagged payload in headless Chromium and reports CONFIRMED only when the
canary actually fires through an execution channel (hooked sink or dialog). If
Playwright/Chromium is absent the verifier SKIPS (not fails), so the pure test
suite and offline/mock runs stay browser-free.
"""
from __future__ import annotations

import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)                                   # verify/ (siblings)
sys.path.insert(0, os.path.dirname(_HERE))                  # engine/ (payloads)

import base                     # noqa: E402
import dom_xss_harness          # noqa: E402

VULN_CLASS = "xss"


def verify(finding, scope=None, **opts):
    """Return a base.VerifyResult for a candidate/finding dict."""
    url = base.finding_url(finding)
    if not url:
        return base.skipped(VULN_CLASS, "no testable URL in finding")

    params = base.finding_params(finding) or None
    timeout_ms = int(opts.get("timeout_ms") or finding.get("timeout_ms") or 10000)
    shot = opts.get("screenshot") or finding.get("screenshot")
    proxy = opts.get("proxy") or os.environ.get("BH_PROXY") or None
    try:
        rate_min = int(os.environ.get("BH_RATE_MIN", "0") or "0")
    except ValueError:
        rate_min = 0

    try:
        results = dom_xss_harness.run(url, params, timeout_ms, shot, proxy,
                                      scope=scope, rate_min=rate_min)
    except dom_xss_harness.ScopeError as exc:
        return base.skipped(VULN_CLASS, "out of scope: %s" % exc)
    except FileNotFoundError:
        return base.skipped(VULN_CLASS, "playwright/chromium not installed")
    except ValueError as exc:
        return base.skipped(VULN_CLASS, "nothing to test: %s" % exc)
    except Exception as exc:  # noqa: BLE001  never break the engine
        return base.skipped(VULN_CLASS, "browser run failed: %s: %s"
                            % (type(exc).__name__, exc))

    fired = [r for r in results if r.severity == dom_xss_harness.CONFIRMED]
    if fired:
        r = fired[0]
        return base.confirmed(
            VULN_CLASS,
            "payload canary executed in headless Chromium",
            "%s on param %s via %s (%s)" % (r.evidence, r.param, r.vector, r.where),
            param=r.param, vector=r.vector, where=r.where, url=r.url,
            screenshot=shot or "",
        )
    possible = [r for r in results if r.severity == dom_xss_harness.POSSIBLE]
    if possible:
        r = possible[0]
        return base.rejected(
            VULN_CLASS,
            "reflected but did not execute (likely CSP/auto-escaping) — manual look",
            r.evidence, param=r.param, where=r.where, url=r.url)
    return base.rejected(VULN_CLASS, "no reflection or execution observed")


def _selftest():
    # No URL -> skipped (never raises, never launches a browser).
    assert verify({}).status == base.SKIPPED
    # With a URL but a deny-all scope, the harness refuses BEFORE launching a
    # browser or touching the network -> skipped. This keeps the self-test
    # offline whether or not Playwright is installed.
    class DenyAll:
        def in_scope_host(self, u):
            return False
    r = verify({"url": "https://example.test/s?q=1"}, scope=DenyAll())
    assert r.status == base.SKIPPED and r.vuln_class == "xss", r.status
    print("xss.py self-test: PASS")


if __name__ == "__main__":
    _selftest()
