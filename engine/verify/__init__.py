# engine/verify/__init__.py
"""Deterministic verifier layer — the discovery->verify split.

The engine's hunt phase produces CANDIDATES (what the model/scanners think is a
bug). Nothing becomes a reported FINDING until a deterministic verifier here
reproduces it. That raises recall (a browser catches DOM/fragment XSS the HTTP
layer can't see) and precision (reflection-without-execution is rejected, not
reported).

`get_verifier(vuln_class)` returns a callable `verify(finding, scope=None,
**opts) -> base.VerifyResult`, or None when no deterministic verifier covers the
class (the engine then falls back to the model's own judgment). Verifiers are
imported lazily so importing this package never pulls in Playwright.
"""
from __future__ import annotations

import importlib
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)
_ENGINE = os.path.dirname(_HERE)
if _ENGINE not in sys.path:
    sys.path.insert(0, _ENGINE)

# class-name substring -> verifier module (in this package). First match wins.
_ROUTES = [
    (("xss", "csti", "cross-site scripting"), "xss"),
]


def available():
    """Vuln-class keys that have a deterministic verifier."""
    return sorted({mod for _, mod in _ROUTES})


def get_verifier(vuln_class):
    vc = (vuln_class or "").lower()
    for needles, mod in _ROUTES:
        if any(n in vc for n in needles):
            try:
                return importlib.import_module(mod).verify
            except Exception:
                return None
    return None


def _selftest():
    assert callable(get_verifier("xss"))
    assert callable(get_verifier("hunt-xss-dom"))
    assert callable(get_verifier("reflected-xss"))
    assert get_verifier("sqli") is None
    assert get_verifier("") is None
    assert "xss" in available()
    print("__init__.py self-test: PASS")


if __name__ == "__main__":
    _selftest()
