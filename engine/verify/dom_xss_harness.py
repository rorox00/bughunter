# engine/verify/dom_xss_harness.py
"""DOM / reflected XSS harness — CONFIRMS client-side JS execution in a real browser.

The rest of the engine is confirmation-poor for client-side bugs: the HTTP layer
sees a payload echoed in HTML but cannot tell whether it actually *executed*. CSP,
framework auto-escaping, or a sink that never reaches eval/innerHTML all silently
neuter a reflected payload. This harness drives headless Chromium (Playwright),
injects a uniquely-tagged payload into each query parameter AND each URL-fragment
key, and reports CONFIRMED only when the browser fires the payload's canary — via
a hooked `window.__bhx` sink or an `alert`/`prompt`/`confirm` dialog. That turns
"reflected, maybe" into a proven DOM XSS, and the same run grabs a screenshot.

Why the fragment matters: fragment-based DOM XSS (`#q=...`) never reaches the
server, so server-side scanners miss it entirely. This harness tests it.

SAFETY (enforced here, not just intended):
- SCOPE: a `scope` object (anything with `.in_scope_host(url)`) is checked before
  a browser is ever launched; an out-of-scope URL raises ScopeError.
- READ-ONLY: only navigates GET URLs with payloads in the query/fragment. It
  never submits a form, never sends a body — standard non-intrusive detection.
- ROUTING: honours an explicit `proxy` (e.g. Burp over the engagement VPN).
- RATE: an optional `rate_min` (requests/min) spaces navigations in code.

Payload generation, URL construction, and hit classification are PURE and unit-
tested offline. Only `run()` imports Playwright and touches a browser, so the
self-test (and CI) need no browser installed.

CLI:
  python3 -m engine.verify.dom_xss_harness "https://app.target/search?q=test"
  python3 -m engine.verify.dom_xss_harness URL --params q,name,redirect --json
  python3 -m engine.verify.dom_xss_harness "https://app.target/#name=x" --shot out.png
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import uuid
from dataclasses import dataclass, asdict
from urllib.parse import (urlsplit, urlunsplit, parse_qsl, parse_qs,
                          urlencode, quote)

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import payloads  # noqa: E402  (engine/payloads.py)

CONFIRMED, POSSIBLE = "[CONFIRMED]", "[POSSIBLE]"


class ScopeError(Exception):
    """Raised when asked to test a URL outside the authorized scope."""


def canary() -> str:
    """A unique, greppable marker so an execution can't be confused with a
    coincidental page string. Short — some sinks truncate."""
    return "bhx" + uuid.uuid4().hex[:10]


@dataclass
class Test:
    marker: str      # canary carried by this test's payload
    param: str       # injection point (query key or fragment key)
    where: str       # "query" | "fragment"
    vector: str      # human label for the breakout class
    raw: str         # the payload string
    url: str         # the constructed test URL


@dataclass
class Result:
    param: str
    where: str
    vector: str
    severity: str    # CONFIRMED | POSSIBLE
    evidence: str
    url: str

    def to_dict(self):
        return asdict(self)


# --- pure helpers (offline-tested) ---------------------------------------

def split_fragment_params(fragment: str) -> dict:
    """Parse `a=1&b=2` style fragments into {key:[vals]}. Empty if not k=v."""
    return parse_qs(fragment) if fragment and "=" in fragment else {}


def discover_params(url: str):
    """(query_keys, fragment_keys) present in the URL."""
    s = urlsplit(url)
    q = [k for k, _ in parse_qsl(s.query, keep_blank_values=True)]
    frag = list(split_fragment_params(s.fragment).keys())
    return q, frag


def _inject_query(url: str, param: str, value: str) -> str:
    s = urlsplit(url)
    pairs = parse_qsl(s.query, keep_blank_values=True)
    keys = {k for k, _ in pairs}
    if param in keys:
        pairs = [(k, value if k == param else v) for k, v in pairs]
    else:
        pairs = pairs + [(param, value)]
    query = urlencode(pairs, quote_via=quote)
    return urlunsplit((s.scheme, s.netloc, s.path, query, s.fragment))


def _inject_fragment(url: str, param: str, value: str) -> str:
    # Fragment payloads are left RAW: the client JS reads location.hash and the
    # breakout only works unencoded. The fragment never reaches the server.
    s = urlsplit(url)
    fp = split_fragment_params(s.fragment)
    if fp:
        parts = []
        placed = False
        for k, v in fp.items():
            if k == param:
                parts.append("%s=%s" % (k, value))
                placed = True
            else:
                parts.append("%s=%s" % (k, v[0] if isinstance(v, list) else v))
        if not placed:
            parts.append("%s=%s" % (param, value))
        frag = "&".join(parts)
    else:
        frag = "%s=%s" % (param, value)
    return urlunsplit((s.scheme, s.netloc, s.path, s.query, frag))


def build_tests(url: str, params=None, max_per_point: int = 0):
    """Construct the full battery of tests for a URL.

    For each injection point (each given/discovered query key AND fragment key)
    build one Test per DOM payload vector, injected into both the query and the
    fragment. Each injection point gets its own canary so a fire is unambiguous."""
    params = list(params or [])
    qkeys, fkeys = discover_params(url)
    if not params:
        params = qkeys + fkeys
    if not params:
        params = ["q"]      # nothing to go on; probe a conventional key
    # which 'where' to test for each param: if it's a known fragment key, test
    # fragment; if a known query key, test query; unknown -> test BOTH.
    tests = []
    for p in params:
        marker = canary()
        battery = payloads.xss_dom(marker)
        if max_per_point:
            battery = battery[:max_per_point]
        wheres = []
        if p in qkeys:
            wheres.append("query")
        if p in fkeys:
            wheres.append("fragment")
        if not wheres:
            wheres = ["query", "fragment"]
        for where in wheres:
            for vector, raw in battery:
                turl = (_inject_query(url, p, raw) if where == "query"
                        else _inject_fragment(url, p, raw))
                tests.append(Test(marker, p, where, vector, raw, turl))
    return tests


def classify_hit(fired: bool, reflected: bool):
    """Map observed browser state for one test to a severity (or None)."""
    if fired:
        return CONFIRMED
    if reflected:
        return POSSIBLE
    return None


# --- browser run (lazy Playwright; the only impure part) ------------------

def run(url, params=None, timeout_ms=10000, shot=None, proxy=None,
        scope=None, rate_min=0, max_per_point=0):
    """Fire the battery in headless Chromium and return a list[Result].

    Raises ScopeError if `scope` rejects the URL, FileNotFoundError if Playwright
    /Chromium is not installed, ValueError if there is nothing to test."""
    if scope is not None and not scope.in_scope_host(url):
        raise ScopeError("refusing out-of-scope URL: %s" % url)

    tests = build_tests(url, params, max_per_point)
    if not tests:
        raise ValueError("no injection points")

    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise FileNotFoundError(
            "playwright not installed (pip install playwright && "
            "playwright install chromium)") from exc

    ua = os.environ.get("BH_UA", "bughunter/dom_xss_harness")
    tag = os.environ.get("BH_UA_TAG", "")
    if tag and tag.strip() not in ua:
        ua = ua + tag
    delay = (60.0 / rate_min) if rate_min and rate_min > 0 else 0.0

    hits = []          # markers reported via the hooked sink or a dialog
    results = []
    got_confirmed = False

    launch_kw = {"headless": True}
    if proxy:
        launch_kw["proxy"] = {"server": proxy}

    with sync_playwright() as pw:
        browser = pw.chromium.launch(**launch_kw)
        context = browser.new_context(ignore_https_errors=True, user_agent=ua)
        # A page-world hook the payload calls: window.__bhx('<marker>').
        context.expose_function("__bhx", lambda m: hits.append(str(m)))
        context.add_init_script("window.__bhx = window.__bhx || function(){};")
        page = context.new_page()
        # alert/prompt/confirm all surface as dialogs; capture the message.
        page.on("dialog", lambda d: (hits.append(d.message), _safe_dismiss(d)))

        try:
            for t in tests:
                baseline = len(hits)
                try:
                    page.goto(t.url, timeout=timeout_ms, wait_until="load")
                    page.wait_for_timeout(350)   # let async sinks/handlers fire
                except Exception:
                    pass  # navigation hiccup: treat as no-fire, keep going
                fresh = hits[baseline:]
                fired = t.marker in fresh
                reflected = False
                if not fired:
                    try:
                        reflected = t.marker in page.content()
                    except Exception:
                        reflected = False
                sev = classify_hit(fired, reflected)
                if sev is None:
                    if delay:
                        page.wait_for_timeout(int(delay * 1000))
                    continue
                ev = ("canary %s executed via %s (%s on %s)"
                      % (t.marker, t.vector, t.where, t.param)) if fired else \
                     ("canary %s reflected but did not execute" % t.marker)
                results.append(Result(t.param, t.where, t.vector, sev, ev, t.url))
                if sev == CONFIRMED and not got_confirmed:
                    got_confirmed = True
                    if shot:
                        try:
                            page.screenshot(path=shot, full_page=True)
                        except Exception:
                            pass
                    break  # one proven execution is enough; stop touching target
                if delay:
                    page.wait_for_timeout(int(delay * 1000))
        finally:
            context.close()
            browser.close()

    return results


def _safe_dismiss(dialog):
    try:
        dialog.dismiss()
    except Exception:
        pass


# --- CLI ------------------------------------------------------------------

def _main(argv=None):
    ap = argparse.ArgumentParser(description="DOM/reflected XSS execution harness")
    ap.add_argument("url")
    ap.add_argument("--params", help="comma-separated injection points")
    ap.add_argument("--timeout", type=int, default=10000, help="per-nav ms")
    ap.add_argument("--shot", help="screenshot path on first CONFIRMED")
    ap.add_argument("--proxy", default=os.environ.get("BH_PROXY") or None)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    params = [p for p in (args.params or "").split(",") if p] or None
    try:
        res = run(args.url, params, args.timeout, args.shot, args.proxy)
    except FileNotFoundError as e:
        print(e, file=sys.stderr)
        return 3
    except (ScopeError, ValueError) as e:
        print(e, file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps([r.to_dict() for r in res], indent=2))
    else:
        if not res:
            print("no reflection/execution")
        for r in res:
            print("%s %s via %s (%s)\n  %s" % (r.severity, r.param, r.vector, r.where, r.url))
    return 0 if res else 1


# --- offline self-test (pure functions only; no browser, no network) ------

def _selftest():
    # canary uniqueness + shape
    a, b = canary(), canary()
    assert a != b and a.startswith("bhx") and len(a) == 13

    # fragment parsing
    assert split_fragment_params("a=1&b=2") == {"a": ["1"], "b": ["2"]}
    assert split_fragment_params("plainfrag") == {}

    # param discovery (query + fragment)
    q, f = discover_params("https://t.test/s?q=1&r=2#name=x&y=z")
    assert q == ["q", "r"] and f == ["name", "y"], (q, f)

    # query injection replaces an existing key and url-encodes the payload
    inj = _inject_query("https://t.test/s?q=1&r=2", "q", '"><svg onload=1>')
    assert "r=2" in inj and "q=1" not in inj and "svg" in inj
    s = urlsplit(inj)
    assert dict(parse_qsl(s.query))["q"] == '"><svg onload=1>'

    # query injection appends an unknown key
    inj2 = _inject_query("https://t.test/s?a=1", "q", "X")
    assert "a=1" in inj2 and "q=X" in inj2

    # fragment injection keeps the payload RAW (unencoded breakout)
    frag = _inject_fragment("https://t.test/p#name=orig", "name", '"><img src=x>')
    assert frag.endswith('#name="><img src=x>'), frag
    frag2 = _inject_fragment("https://t.test/p", "q", "<svg>")
    assert frag2.endswith("#q=<svg>"), frag2

    # build_tests: each point gets its own marker; both query+fragment for an
    # unknown param; markers unique across points
    tests = build_tests("https://t.test/s?q=1", ["q", "new"])
    markers = {t.marker for t in tests}
    assert len(markers) == 2, markers                      # one per param
    qparam = [t for t in tests if t.param == "q"]
    assert {t.where for t in qparam} == {"query"}          # known query key
    nparam = [t for t in tests if t.param == "new"]
    assert {t.where for t in nparam} == {"query", "fragment"}
    assert all(t.marker in t.raw for t in tests)           # canary in payload
    assert all(t.url.startswith("https://t.test/") for t in tests)

    # no params, no query -> conventional probe key, both wheres
    t0 = build_tests("https://t.test/path")
    assert {t.where for t in t0} == {"query", "fragment"}
    assert all(t.param == "q" for t in t0)

    # classification
    assert classify_hit(True, False) == CONFIRMED
    assert classify_hit(False, True) == POSSIBLE
    assert classify_hit(False, False) is None

    # scope gate rejects out-of-scope BEFORE any Playwright import/launch
    class DenyAll:
        def in_scope_host(self, u):
            return False
    try:
        run("https://evil.test/x", scope=DenyAll())
        raise AssertionError("scope gate did not fire")
    except ScopeError:
        pass

    print("dom_xss_harness.py self-test: PASS")


if __name__ == "__main__":
    if len(sys.argv) == 1:
        _selftest()
    else:
        raise SystemExit(_main())
