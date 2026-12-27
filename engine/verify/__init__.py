# engine/verify/__init__.py
"""Deterministic verifier layer — the discovery->verify split.

The engine's hunt phase produces CANDIDATES (what the model/scanners think is a
bug). Nothing becomes a reported FINDING until a deterministic verifier here
reproduces it. That raises recall (a browser catches DOM/fragment XSS the HTTP
layer can't see; an OOB callback proves a blind SSRF) and precision (reflection
without execution, a public resource, or a reachable-but-empty path are
rejected, not reported).

`get_verifier(vuln_class)` returns a callable `verify(finding, scope=None,
**opts) -> base.VerifyResult`, or None when no deterministic verifier covers the
class (the engine then falls back to the model's own judgment). Verifiers import
lazily, so importing this package never pulls in Playwright or opens a socket.

Matching: a bare single-word needle must equal a whole TOKEN of the class name
(so "rce" matches "rce"/"os command injection" but NOT "source-leak" or
"forced-browse"); a needle containing a space or hyphen matches as a substring
(specific enough to be safe).
"""
from __future__ import annotations

import importlib
import os
import re
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)
_ENGINE = os.path.dirname(_HERE)
if _ENGINE not in sys.path:
    sys.path.insert(0, _ENGINE)

# (needles, module). First match wins; specific routes precede the OOB catch-all.
_ROUTES = [
    (("xss", "csti", "cross-site scripting"), "xss"),
    (("idor", "bola", "insecure direct object reference", "broken object level"), "idor"),
    (("open-redirect", "open redirect", "redirect"), "redirect"),
    (("auth-bypass", "authentication bypass", "forced-browse", "forced browse"), "auth_bypass"),
    (("sensitive-file", "sensitive file", "info-disclosure", "information disclosure",
      "secret", "source-leak", "info-leak"), "sensitive_file"),
    (("sqli", "sql injection", "sql-injection"), "sqli"),
    (("cors", "cross-origin"), "cors"),
    (("jwt", "json web token"), "jwt"),
    (("crlf", "header-injection", "header injection", "response splitting",
      "response-splitting"), "crlf"),
    (("ssrf", "server-side request forgery", "xxe", "xml external entity",
      "rce", "command injection", "log4shell", "log4j", "blind"), "oob"),
]


def _tokens(vc):
    return {t for t in re.split(r"[^a-z0-9]+", (vc or "").lower()) if t}


def available():
    return sorted({mod for _, mod in _ROUTES})


def get_verifier(vuln_class):
    vc = (vuln_class or "").lower()
    toks = _tokens(vc)
    for needles, mod in _ROUTES:
        for n in needles:
            has_sep = (" " in n) or ("-" in n)
            if (has_sep and n in vc) or (not has_sep and n in toks):
                try:
                    return importlib.import_module(mod).verify
                except Exception:
                    return None
    return None


def _selftest():
    assert get_verifier("xss") and get_verifier("hunt-xss-dom")
    assert get_verifier("idor") and get_verifier("bola")
    assert get_verifier("open-redirect")
    assert get_verifier("auth-bypass")
    assert get_verifier("ssrf") and get_verifier("rce")
    assert get_verifier("sqli")
    assert get_verifier("cors") and get_verifier("jwt")
    assert get_verifier("crlf") and get_verifier("header-injection")
    # token matching must NOT misroute these to the OOB "rce" needle
    import oob, sensitive_file, auth_bypass
    assert get_verifier("source-leak") is sensitive_file.verify
    assert get_verifier("forced-browse") is auth_bypass.verify
    assert get_verifier("secret") is sensitive_file.verify
    # unknown / empty -> no verifier (fall back to model judgment)
    assert get_verifier("prototype-pollution") is None
    assert get_verifier("nosqli") is None   # different payloads; not the sqli oracle
    assert get_verifier("") is None
    assert set(available()) >= {"xss", "idor", "redirect", "auth_bypass",
                                "sensitive_file", "sqli", "oob", "cors", "jwt", "crlf"}
    print("__init__.py self-test: PASS")


if __name__ == "__main__":
    _selftest()
