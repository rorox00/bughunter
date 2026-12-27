# engine/verify/sqli.py
"""SQL-injection verifier — error-signature + time-based oracles.

Two deterministic oracles, most reliable first:

1. error-based: if the finding supplies an `error_signature`, inject a syntax
   breaker and confirm the signature appears on the breaker AND is absent on a
   benign value (so a page that always shows the string can't fool it).
2. time-based: inject a SLEEP/benchmark payload and a baseline payload N times
   each; confirm ONLY when the timing distributions are CLEANLY separated
   (every sleep slower than every baseline, median gap >= ~sleep_seconds). Naive
   timing is the classic false positive — full separation over repeated trials
   is what makes this an oracle rather than a guess.

All requests go through the scope gate; the engine's BH_RATE_MIN throttle spaces
them. Read-only (GET with the payload in the parameter).
"""
from __future__ import annotations

import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
sys.path.insert(0, os.path.dirname(_HERE))
import base  # noqa: E402

VULN_CLASS = "sqli"
_BASELINE = "1"


def sleep_payloads(seconds):
    """DB-generic time-based payloads for `seconds` of delay."""
    s = int(seconds)
    return [
        "1' AND SLEEP(%d)-- -" % s,                        # MySQL (string ctx)
        "1 AND SLEEP(%d)" % s,                             # MySQL (numeric ctx)
        "1'; SELECT pg_sleep(%d)-- -" % s,                 # PostgreSQL
        "1'; WAITFOR DELAY '0:0:%d'-- -" % s,              # MSSQL
        "1' AND 1=randomblob(%d000000)-- -" % s,           # SQLite (work-based)
    ]


def verify(finding, scope=None, **opts):
    url = base.finding_url(finding)
    param = finding.get("param")
    if not url or not param:
        return base.skipped(VULN_CLASS, "sqli verifier needs both url and param")
    if scope is None:
        return base.skipped(VULN_CLASS, "no scope available")

    trace = []

    # ---- Oracle 1: error-based (deterministic, preferred) ------------------
    sig = finding.get("error_signature")
    if sig:
        breaker = str(finding.get("breaker_payload") or "'")
        benign = str(finding.get("benign_value") or _BASELINE)
        ex_b, body_b = base.fetch(base.set_param(url, param, breaker), scope,
                                  note="sqli error breaker")
        ex_n, body_n = base.fetch(base.set_param(url, param, benign), scope,
                                  note="sqli benign baseline")
        trace += [ex_b, ex_n]
        if not ex_b.blocked and not ex_n.blocked:
            if str(sig) in body_b and str(sig) not in body_n:
                return base.confirmed(VULN_CLASS,
                                      "DB error signature on breaker, absent on benign",
                                      "signature %r" % sig, trace=trace, param=param)

    # ---- Oracle 2: time-based (require separated distributions) ------------
    seconds = int(finding.get("sleep_seconds") or 5)
    trials = max(2, int(finding.get("trials") or 3))
    cands = [finding["sleep_payload"]] if finding.get("sleep_payload") else sleep_payloads(seconds)

    baseline_ms = []
    for _ in range(trials):
        ex, _b = base.fetch(base.set_param(url, param, _BASELINE), scope, note="sqli baseline")
        if ex.blocked:
            return base.skipped(VULN_CLASS, "blocked by scope/method gate", trace=trace + [ex])
        baseline_ms.append(ex.elapsed_ms)
    trace.append(ex)

    min_delta = int(seconds * 1000 * 0.8)
    for payload in cands:
        sleep_ms = []
        for _ in range(trials):
            ex, _b = base.fetch(base.set_param(url, param, payload), scope, note="sqli sleep")
            sleep_ms.append(ex.elapsed_ms)
        if base.distributions_separated(baseline_ms, sleep_ms, min_delta):
            return base.confirmed(VULN_CLASS,
                                  "time-based: sleep distribution cleanly separated from baseline",
                                  "payload %r (baseline~%dms, sleep~%dms)"
                                  % (payload, _med(baseline_ms), _med(sleep_ms)),
                                  trace=trace, param=param)

    note = "no DB error signature and no separable timing"
    return base.rejected(VULN_CLASS, note, trace=trace)


def _med(xs):
    from statistics import median
    return int(median(xs)) if xs else 0


def _selftest():
    assert any("pg_sleep(5)" in p for p in sleep_payloads(5))
    assert any("SLEEP(7)" in p for p in sleep_payloads(7))
    # separation math (delegated to base, re-asserted here for the oracle)
    assert base.distributions_separated([90, 110, 100], [5100, 5300, 5050], 4000)
    assert not base.distributions_separated([90, 5200], [5100, 120], 4000)
    # input guards, no network
    assert verify({}).status == base.SKIPPED
    assert verify({"url": "https://t/s?q=1"}).status == base.SKIPPED      # no param
    assert verify({"url": "https://t/s", "param": "q"}, scope=None).status == base.SKIPPED
    print("sqli.py self-test: PASS")


if __name__ == "__main__":
    _selftest()
