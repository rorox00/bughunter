# engine/knowledge.py
"""Generalized-tradecraft knowledge base for bughunter-lite.

Accumulates REUSABLE heuristics across engagements — keyed by tech stack, WAF,
and vuln class — so a lesson learned on one target speeds up the next. It stores
ONLY generalized tradecraft: a sanitizer rejects any entry carrying target-
identifying data (URLs, hostnames, IPs, emails, secrets/tokens), so one client's
data can never cross into another engagement. Stdlib only, no network.

Store: JSONL at $BH_KNOWLEDGE, else <repo>/knowledge/playbook.jsonl.
"""

import hashlib
import json
import os
import re
import time

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_PATH = os.path.join(_REPO, "knowledge", "playbook.jsonl")

# Generic, non-target values that are fine to appear in a generalized lesson.
_IP_OK = {"169.254.169.254", "127.0.0.1", "0.0.0.0", "255.255.255.255", "::1"}
_HOST_OK = {"example.com", "example.org", "example.net", "example.edu",
            "localhost", "metadata.google.internal"}
_TLDS = ("com|net|org|io|gov|edu|co|ai|dev|app|cloud|internal|local|"
         "sg|uk|us|de|fr|jp|in|cn|ru|biz|info|xyz")

_RE_URL = re.compile(r"https?://\S+", re.I)
_RE_EMAIL = re.compile(r"\b[\w.%+-]+@[\w.-]+\.[A-Za-z]{2,}\b")
_RE_IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_RE_HOST = re.compile(r"\b(?:[a-z0-9-]+\.)+(?:" + _TLDS + r")\b", re.I)
_RE_AWS = re.compile(r"AKIA[0-9A-Z]{16}")
_RE_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
_RE_TOKEN = re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}\b")


def scrub_reason(text):
    """Return a string naming the first target-identifying token found, else None.

    This is the safety gate: anything that could tie a lesson to a specific
    target is refused so the KB stays generalized and confidential.
    """
    t = text or ""
    if _RE_URL.search(t):
        return "a URL"
    if _RE_EMAIL.search(t):
        return "an email address"
    if _RE_AWS.search(t):
        return "an AWS key"
    if _RE_JWT.search(t):
        return "a JWT"
    if _RE_TOKEN.search(t):
        return "a secret-like token"
    for m in _RE_IPV4.finditer(t):
        if m.group(0) not in _IP_OK:
            return "an IP address (%s)" % m.group(0)
    for m in _RE_HOST.finditer(t):
        if m.group(0).lower() not in _HOST_OK:
            return "a hostname (%s)" % m.group(0)
    return None


def _as_list(v):
    if v is None:
        return []
    if isinstance(v, str):
        return [v]
    return [str(x) for x in v]


def _load(path):
    try:
        with open(path, encoding="utf-8") as f:
            out = []
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    out.append(json.loads(line))
                except ValueError:
                    continue
            return out
    except OSError:
        return []


def add(lesson, tech=None, waf=None, vuln_class=None, source="engagement", path=None):
    """Append one generalized lesson. Refuse (ValueError) anything with target data.

    Returns the lesson id, or the existing id if it is a duplicate.
    """
    path = path or DEFAULT_PATH
    lesson = (lesson or "").strip()
    if not lesson:
        raise ValueError("empty lesson")

    tech = _as_list(tech)
    classes = _as_list(vuln_class)
    # Gate the lesson AND every tag through the sanitizer.
    for blob in [lesson, waf or ""] + tech + classes:
        reason = scrub_reason(blob)
        if reason:
            raise ValueError("refused: lesson/tag contains %s — store generalized tradecraft only, never target data" % reason)

    lid = "L" + hashlib.sha1(lesson.encode("utf-8")).hexdigest()[:10]
    existing = {e.get("id") for e in _load(path)}
    if lid in existing:
        return lid  # dedup: same lesson text

    entry = {
        "id": lid,
        "lesson": lesson,
        "tech": [t.lower() for t in tech],
        "waf": (waf or "").lower() or None,
        "class": [c.lower() for c in classes],
        "source": source,
        "ts": time.time(),
    }
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")
    return lid


def relevant(tech=None, classes=None, waf=None, limit=20, path=None):
    """Return lessons matching the detected stack/classes/waf (recent first).

    With no filters, returns the most recent lessons. A lesson with no tech/class
    tags is treated as generally applicable and always eligible.
    """
    path = path or DEFAULT_PATH
    tech = {t.lower() for t in _as_list(tech)}
    classes = {c.lower() for c in _as_list(classes)}
    waf = (waf or "").lower() or None

    out = []
    for e in _load(path):
        if not (tech or classes or waf):
            out.append(e)
            continue
        et = set(e.get("tech") or [])
        ec = set(e.get("class") or [])
        generally_applicable = not et and not ec
        hit = (
            generally_applicable
            or (tech and et & tech)
            or (classes and ec & classes)
            or (waf and e.get("waf") == waf)
        )
        if hit:
            out.append(e)
    out.sort(key=lambda e: e.get("ts", 0), reverse=True)
    return out[:limit]


def format_for_prompt(lessons):
    """Render lessons as compact markdown bullets for priming a hunt."""
    lines = []
    for e in lessons:
        tags = ",".join((e.get("tech") or []) + (e.get("class") or [])) or "general"
        lines.append("- [%s] %s" % (tags, e.get("lesson", "")))
    return "\n".join(lines)


# --- session learning (deterministic; template-driven, never free text) ---

def _family(vclass):
    """Map a finding's class to a lesson family. Token/substring aware so e.g.
    'hunt-xss-dom' -> xss and 'os command injection' -> blind-oob."""
    vc = (vclass or "").lower()
    toks = set(re.split(r"[^a-z0-9]+", vc))
    if {"xss", "csti"} & toks or "cross-site scripting" in vc:
        return "xss"
    if {"idor", "bola"} & toks:
        return "idor"
    if "open-redirect" in vc or "redirect" in toks:
        return "open-redirect"
    if "auth-bypass" in vc or "forced-browse" in vc or "authentication bypass" in vc:
        return "auth-bypass"
    if ({"secret"} & toks) or "sensitive-file" in vc or "info-leak" in vc or "source-leak" in vc:
        return "sensitive-file"
    if {"ssrf", "xxe", "rce", "log4shell", "log4j"} & toks or "command injection" in vc:
        return "blind-oob"
    if {"sqli"} & toks or "sql injection" in vc:
        return "sqli"
    return None

# (family, status, mechanism-or-None) -> generalized lesson. Mechanism is a
# whitelisted token taken from the verifier's own extra fields, never raw text,
# so no target data can reach the store.
_LESSONS = {
    ("xss", "confirmed", "fragment"): "DOM XSS fired through a URL-fragment sink — always test #fragment keys, not just query params; server-side scanners miss these entirely.",
    ("xss", "confirmed", None): "Reflected/DOM XSS confirmed by real-browser execution — prove the canary actually runs (CSP/auto-escaping neuter many reflections).",
    ("xss", "rejected", None): "A reflected XSS payload echoed but did not execute (CSP/auto-escaping) — never report reflection as XSS without browser execution.",
    ("idor", "confirmed", None): "IDOR holds only with a two-identity differential: attacker read the victim marker AND the unauth control was denied. Single-identity 'IDOR' is usually N/A.",
    ("idor", "rejected", None): "A suspected IDOR was a public resource (the unauth control also returned it) — always run the unauth control before claiming broken access control.",
    ("sqli", "confirmed", "time"): "Time-based SQLi is trustworthy only when sleep vs baseline timings fully separate over repeated trials; one slow response is jitter.",
    ("sqli", "confirmed", "error"): "Error-based SQLi: confirm the DB error signature appears on the breaker AND is absent on a benign value, so a constant string can't fool it.",
    ("sqli", "rejected", None): "Timing looked suspicious but the distributions overlapped — treat as no SQLi; naive timing is the top false positive.",
    ("open-redirect", "confirmed", None): "Open redirect needs a 3xx whose Location resolves to an external attacker host — a reflected next= value alone is not enough.",
    ("open-redirect", "rejected", None): "A reflected redirect parameter never produced a 3xx — reflection != redirect; don't report it.",
    ("auth-bypass", "confirmed", None): "Auth bypass confirmed by an anonymous 200 carrying a privileged success marker — a bare 200 is never proof.",
    ("auth-bypass", "rejected", None): "A privileged path returned 200 to an anonymous request but without the privileged marker (public/login page) — not a bypass.",
    ("sensitive-file", "confirmed", None): "Secret disclosure needs a secret pattern matched in a 200 body — a reachable path alone is not a disclosure.",
    ("sensitive-file", "rejected", None): "A reachable path returned 200 but no secret content — reachable != disclosure.",
    ("blind-oob", "confirmed", None): "Blind SSRF/XXE/RCE/Log4Shell is confirmed only by an out-of-band callback to a unique collaborator host — no callback, no finding.",
}


def _mechanism(fam, verify):
    """Extract a whitelisted mechanism token from a verifier result dict."""
    extra = verify.get("extra") or {}
    note = (verify.get("note") or "").lower()
    if fam == "xss" and extra.get("where") == "fragment":
        return "fragment"
    if fam == "sqli":
        if "time-based" in note or "timing" in note:
            return "time"
        if "signature" in note:
            return "error"
    return None


# Stack-specific tradecraft: detected tech -> a generalized lesson tagged with
# that tech, so priming on the same stack next time surfaces it. No target data.
_TECH_LESSONS = {
    "nextjs": "Next.js: probe /_next/data/<buildId>/*.json and /api/* route handlers — build manifests and data routes often leak server props.",
    "next": "Next.js: probe /_next/data/<buildId>/*.json and /api/* route handlers — build manifests and data routes often leak server props.",
    "react": "React SPAs: mine the webpack bundle for API routes and feature flags; client-side authz is common and must be retested server-side.",
    "angular": "Angular: test client-side template injection via {{ }} interpolation and sanitizer bypasses.",
    "vue": "Vue SPAs: check v-html sinks and client-side routing guards that are not enforced server-side.",
    "graphql": "GraphQL: run introspection, then test field-level authz (BOLA) and alias/batching-based rate-limit bypass.",
    "apollo": "GraphQL/Apollo: introspection + field-level authz (BOLA) and batched-alias abuse.",
    "wordpress": "WordPress: enumerate /wp-json/wp/v2/users and plugin routes; outdated plugins are the usual entry.",
    "express": "Express/Node: test prototype pollution via __proto__ in query/body keys and traversal in static middleware.",
    "spring": "Spring: probe actuator endpoints (/actuator/*, /env, /heapdump) for exposure.",
    "laravel": "Laravel: check /telescope and /_ignition routes and APP_DEBUG error pages for leakage.",
    "django": "Django: DEBUG=True error pages leak settings; check /admin and the DRF browsable API for authz gaps.",
}


def tech_lessons(techs):
    """Generalized stack-specific lessons for the detected tech, tagged so they
    surface when priming the same stack again. Returns [{lesson, tech}]."""
    out, seen = [], set()
    for t in techs or []:
        key = str(t).lower()
        lesson = _TECH_LESSONS.get(key)
        if lesson and lesson not in seen:
            seen.add(lesson)
            out.append({"lesson": lesson, "tech": [key]})
    return out


def lessons_from_run(findings):
    """Turn this session's verifier outcomes into generalized lessons.

    Pure: reads only the class + verifier status + a whitelisted mechanism token;
    emits fixed template text tagged with the (generic) vuln class. No URL, host,
    param or evidence string is ever used, so the output carries no target data.
    Returns a de-duplicated list of {lesson, vuln_class} dicts."""
    seen, out = set(), []
    for f in findings or []:
        fam = _family(f.get("class"))
        v = f.get("_verify") or {}
        status = v.get("status")
        if not fam or status not in ("confirmed", "rejected"):
            continue
        mech = _mechanism(fam, v)
        lesson = _LESSONS.get((fam, status, mech)) or _LESSONS.get((fam, status, None))
        if not lesson:
            continue
        key = (fam, status, mech)
        if key in seen:
            continue
        seen.add(key)
        out.append({"lesson": lesson, "vuln_class": fam})
    return out


if __name__ == "__main__":
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        kb = os.path.join(tmp, "playbook.jsonl")

        lid = add("Next.js apps frequently expose /_next/data/*.json; check it for data leakage.",
                  tech=["nextjs"], vuln_class="info-leak", path=kb)
        assert lid.startswith("L")
        # Dedup: same text -> same id, one entry.
        assert add("Next.js apps frequently expose /_next/data/*.json; check it for data leakage.",
                   tech=["nextjs"], path=kb) == lid
        assert len(_load(kb)) == 1

        # A generic non-target IP (cloud metadata) is allowed in the text.
        add("SSRF often reaches cloud metadata at 169.254.169.254; confirm before claiming impact.",
            vuln_class="ssrf", path=kb)
        # An untagged lesson is generally applicable to any engagement.
        add("Always diff a baseline vs a variant response before claiming a difference is a bug.",
            path=kb)

        # relevant() filtering.
        assert any("_next" in e["lesson"] for e in relevant(tech=["nextjs"], path=kb))
        assert not any("_next" in e["lesson"] for e in relevant(tech=["django"], path=kb))
        # class-tagged lesson surfaces for its class
        assert any("metadata" in e["lesson"] for e in relevant(classes=["ssrf"], path=kb))
        # untagged lesson surfaces regardless of the stack asked for
        assert any("baseline vs a variant" in e["lesson"] for e in relevant(tech=["django"], path=kb))

        # The sanitizer refuses any target-identifying data.
        for bad in [
            "IDOR at https://acme-corp.com/api/users/42 leaks PII",   # url
            "target host login.acme-corp.com has an open redirect",   # hostname
            "server 203.0.113.9 exposes /admin",                      # ip
            "admin contact was alice@acme-corp.com",                  # email
            "leaked key AKIAIOSFODNN7EXAMPLE in the JS bundle",       # aws key
        ]:
            try:
                add(bad, path=kb)
                raise AssertionError("sanitizer should have refused: %r" % bad)
            except ValueError:
                pass

        # Nothing forbidden leaked into the store.
        blob = open(kb, encoding="utf-8").read()
        for needle in ("acme-corp", "203.0.113.9", "alice@", "AKIA"):
            assert needle not in blob, needle

        # --- session learning: outcomes -> generalized lessons ---
        assert _family("hunt-xss-dom") == "xss"
        assert _family("os command injection") == "blind-oob"
        assert _family("open-redirect") == "open-redirect"
        assert _family("prototype-pollution") is None
        run = [
            {"class": "hunt-xss-dom", "_verify": {"status": "confirmed", "extra": {"where": "fragment"}}},
            {"class": "sqli", "_verify": {"status": "confirmed", "note": "time-based: separated"}},
            {"class": "idor", "_verify": {"status": "rejected", "note": "public"}},
            {"class": "nosqli", "_verify": {"status": "confirmed"}},   # no family -> ignored
            {"class": "xss", "_verify": {"status": "skipped"}},        # skipped -> ignored
        ]
        lessons = lessons_from_run(run)
        texts = " ".join(l["lesson"] for l in lessons)
        assert any("fragment" in t for t in [l["lesson"] for l in lessons]), lessons
        assert "Time-based SQLi" in texts and "public resource" in texts
        assert len(lessons) == 3, lessons    # xss, sqli, idor; nosqli+skipped dropped
        # every synthesized lesson must pass the sanitizer (carries no target data)
        for l in lessons:
            add(l["lesson"], vuln_class=l["vuln_class"], source="selftest", path=kb)
        # de-dup within a run
        assert len(lessons_from_run(run + run)) == 3

        # tech lessons: tagged with the stack, de-duplicated, sanitizer-safe
        tl = tech_lessons(["nextjs", "nextjs", "graphql", "unknownstack"])
        assert len(tl) == 2, tl                       # nextjs + graphql; unknown dropped
        assert all(t["tech"] for t in tl)
        for t in tl:
            add(t["lesson"], tech=t["tech"], source="selftest", path=kb)
        # a nextjs-tagged lesson surfaces when priming nextjs, not django
        assert any("_next" in e["lesson"] for e in relevant(tech=["nextjs"], path=kb))

    print("knowledge.py self-test: PASS")
