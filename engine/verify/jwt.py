# engine/verify/jwt.py
"""JWT verifier — offline, deterministic token-weakness oracle.

Works on a token string (finding["jwt"]); no network needed, so it never risks
the target. Two deterministic checks:

  - weak HMAC secret: for HS256/384/512, try a small secret wordlist (plus any
    finding-supplied secrets) and CONFIRM if one reproduces the signature — that
    means tokens are forgeable. The secret is masked in the evidence.
  - alg=none: the token header declares no signature. We can't prove the server
    ACCEPTS it without a live request, so this is reported as SKIPPED with a
    note to test acceptance — never a silent false positive.

Anything else (RS/ES with an unknown key) is rejected: no offline oracle.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
sys.path.insert(0, os.path.dirname(_HERE))
import base  # noqa: E402

VULN_CLASS = "jwt"

_WORDLIST = ["secret", "password", "changeme", "key", "jwt", "admin", "123456",
             "secretkey", "your-256-bit-secret", "test", "supersecret", "private",
             "s3cr3t", "token", "qwerty", "default"]
_HASHES = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}


def _b64url_decode(seg):
    seg += "=" * (-len(seg) % 4)
    return base64.urlsafe_b64decode(seg.encode("ascii"))


def parse_header(token):
    parts = token.split(".")
    if len(parts) < 2:
        return None, None
    try:
        return parts, json.loads(_b64url_decode(parts[0]))
    except Exception:
        return None, None


def hs_secret(token, candidates):
    """Return the first candidate secret that reproduces the HMAC signature, else
    None. Pure (no network)."""
    parts, header = parse_header(token)
    if not parts or len(parts) != 3:
        return None
    alg = str((header or {}).get("alg", "")).upper()
    h = _HASHES.get(alg)
    if not h:
        return None
    signing = (parts[0] + "." + parts[1]).encode("ascii")
    for secret in candidates:
        sig = base64.urlsafe_b64encode(
            hmac.new(secret.encode("utf-8"), signing, h).digest()).rstrip(b"=").decode()
        if hmac.compare_digest(sig, parts[2]):
            return secret
    return None


def _mask(s):
    return (s[0] + "***" + "(len %d)" % len(s)) if s else s


def verify(finding, scope=None, **opts):
    token = (finding.get("jwt") or finding.get("token") or "").strip()
    if not token or token.count(".") < 1:
        return base.skipped(VULN_CLASS, "no JWT in finding (set finding['jwt'])")
    parts, header = parse_header(token)
    if not header:
        return base.skipped(VULN_CLASS, "could not parse JWT header")
    alg = str(header.get("alg", "")).upper()

    if alg in ("NONE", ""):
        return base.skipped(VULN_CLASS,
                            "alg=none declared — test server acceptance live (strip signature)")

    if alg in _HASHES:
        wl = list(finding.get("secrets") or []) + _WORDLIST
        hit = hs_secret(token, wl)
        if hit:
            return base.confirmed(VULN_CLASS,
                                  "JWT signed with a guessable HMAC secret — tokens are forgeable",
                                  "secret=%s alg=%s" % (_mask(hit), alg), alg=alg)
        return base.rejected(VULN_CLASS, "HMAC secret not in wordlist (no offline forge)", alg=alg)

    return base.rejected(VULN_CLASS,
                         "asymmetric alg %s with unknown key — no offline oracle" % alg, alg=alg)


def _selftest():
    # build a real HS256 token signed with a weak secret
    def mk(alg, payload, secret):
        hdr = base64.urlsafe_b64encode(json.dumps({"alg": alg, "typ": "JWT"}).encode()).rstrip(b"=").decode()
        pl = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
        sig = base64.urlsafe_b64encode(
            hmac.new(secret.encode(), ("%s.%s" % (hdr, pl)).encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
        return "%s.%s.%s" % (hdr, pl, sig)

    weak = mk("HS256", {"sub": "1", "role": "user"}, "secret")
    assert hs_secret(weak, _WORDLIST) == "secret"
    assert verify({"jwt": weak}).status == base.CONFIRMED

    strong = mk("HS256", {"sub": "1"}, "9f83bc2a71e04d55a6c0e1f2b3d4e5f60718293a")
    assert hs_secret(strong, _WORDLIST) is None
    assert verify({"jwt": strong}).status == base.REJECTED

    none_tok = (base64.urlsafe_b64encode(b'{"alg":"none"}').rstrip(b"=").decode()
                + "." + base64.urlsafe_b64encode(b'{"sub":"1"}').rstrip(b"=").decode() + ".")
    assert verify({"jwt": none_tok}).status == base.SKIPPED

    assert verify({}).status == base.SKIPPED
    assert verify({"jwt": "notajwt"}).status == base.SKIPPED
    # evidence never contains the raw secret in full
    r = verify({"jwt": weak})
    assert "secret" not in r.evidence or "***" in r.evidence
    print("jwt.py self-test: PASS")


if __name__ == "__main__":
    _selftest()
