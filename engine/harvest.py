# engine/harvest.py
"""Recon harvesting — endpoint / parameter / URL gathering from HTML + JS.

Pure, stdlib-only extractors plus a scope-gated shallow crawler. This is what
makes the zero-external-tool recon path actually deep: instead of regexing only
the seed page, the engine crawls a few in-scope pages, pulls in their scripts,
and mines the combined corpus for:

  - URLs        (href/src/action, absolute + relative, resolved against the page)
  - endpoints   (API-ish paths, fetch/axios/XHR targets, url:/path: keys)
  - parameters  (query keys, form input names, searchParams.get(), route params)
  - forms       (action + method + input names -> both endpoints and POST params)

Extractors are high-precision (favour few false params over a noisy pile) and
fully offline-tested. The crawler takes an injected `fetch_text(url)->(status,
text)` so it is testable without a socket; recon.py supplies a scope-gated,
rate-limited fetcher built on transport.
"""
from __future__ import annotations

import re
from urllib.parse import urljoin, urlsplit

# assets we never enqueue for crawling (not HTML)
_ASSET_EXT = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
              ".woff", ".woff2", ".ttf", ".eot", ".map", ".pdf", ".zip", ".mp4",
              ".webp", ".avif")

_ATTR_URL = re.compile(r'(?:href|src|action)\s*=\s*["\']([^"\'#]+)["\']', re.I)
_STR_URL = re.compile(r'["\'](https?://[^"\'\s<>]+|/[A-Za-z0-9_][\w./~\-]*)["\']')
_ABS_PATH = re.compile(r'["\'](/[A-Za-z0-9_][\w./\-]{1,})["\']')
_FETCHY = re.compile(
    r'(?:fetch|axios\.(?:get|post|put|patch|delete|request)|\.open)\(\s*["\']([^"\']+)["\']',
    re.I)
_URLKEY = re.compile(r'(?:url|uri|path|endpoint|action)\s*:\s*["\']([^"\']+)["\']', re.I)

_QS_PARAM = re.compile(r'[?&]([A-Za-z0-9_\-\[\]]{1,40})=')
_INPUT_NAME = re.compile(r'<(?:input|select|textarea)\b[^>]*\bname\s*=\s*["\']([^"\']+)["\']', re.I)
_SEARCHPARAMS = re.compile(r'searchParams\.(?:get|getAll|has)\(\s*["\']([^"\']+)["\']')
_USP_GET = re.compile(r'URLSearchParams\([^)]*\)\s*\.\s*(?:get|getAll|has)\(\s*["\']([^"\']+)["\']')
_GETPARAM = re.compile(r'getParameter\(\s*["\']([^"\']+)["\']')

_FORM = re.compile(r'<form\b([^>]*)>(.*?)</form>', re.I | re.S)
_FORM_ACTION = re.compile(r'\baction\s*=\s*["\']([^"\']*)["\']', re.I)
_FORM_METHOD = re.compile(r'\bmethod\s*=\s*["\']([^"\']*)["\']', re.I)


def _norm(u):
    return u.strip().strip('"\'')


def _is_asset(path):
    return urlsplit(path).path.lower().endswith(_ASSET_EXT)


def extract_urls(base, text):
    """Absolute URLs discoverable in `text`, resolved against `base`. Skips
    javascript:/mailto:/data:/tel: and in-page fragments."""
    out = set()
    for m in list(_ATTR_URL.findall(text)) + list(_STR_URL.findall(text)):
        u = _norm(m)
        if not u or u.startswith(("javascript:", "mailto:", "data:", "tel:", "#")):
            continue
        absu = urljoin(base, u)
        if absu.startswith(("http://", "https://")):
            out.add(absu.split("#", 1)[0])
    return sorted(out)


def extract_endpoints(text):
    """API-ish endpoints: root-relative paths, fetch/axios/XHR targets, and
    url:/path: config values. Relative and absolute, de-duplicated."""
    out = set()
    for rx in (_ABS_PATH, _FETCHY, _URLKEY):
        for m in rx.findall(text):
            u = _norm(m)
            if u and not u.startswith(("javascript:", "data:", "#")):
                out.add(u)
    return sorted(out)


def extract_params(text):
    """Parameter names from query strings, form fields, and JS URL-param reads.
    High-precision sources only, so the set is worth hunting."""
    out = set()
    for rx in (_QS_PARAM, _INPUT_NAME, _SEARCHPARAMS, _USP_GET, _GETPARAM):
        for m in rx.findall(text):
            p = m.strip()
            if p and len(p) <= 40:
                out.add(p)
    return sorted(out)


def extract_forms(html):
    """Each <form>: {action, method, inputs:[names]}. Gives POST surface and the
    param names that only live in form bodies."""
    forms = []
    for attrs, body in _FORM.findall(html):
        am = _FORM_ACTION.search(attrs)
        mm = _FORM_METHOD.search(attrs)
        inputs = sorted(set(_INPUT_NAME.findall(body)))
        forms.append({
            "action": _norm(am.group(1)) if am else "",
            "method": (mm.group(1).upper() if mm else "GET"),
            "inputs": inputs,
        })
    return forms


def script_srcs(base, html):
    """Resolved <script src> URLs in page order."""
    out = []
    for m in re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', html, re.I):
        out.append(urljoin(base, _norm(m)))
    return out


def crawl(seed, scope, fetch_text, depth=1, max_pages=20):
    """Shallow, in-scope BFS from `seed`.

    `fetch_text(url) -> (status, text)` is injected (so this is socket-free in
    tests and scope/rate-gated in production). Only in-scope, non-asset, same-
    page-kind links are enqueued; in-scope <script src> is fetched into the
    corpus. Returns {corpus, pages, js_urls, urls, forms}."""
    seen, queue = set(), [(seed, 0)]
    corpus_parts, js_urls, all_urls, forms = [], set(), set(), []

    while queue and len(seen) < max_pages:
        url, d = queue.pop(0)
        url = url.split("#", 1)[0]
        if url in seen or not scope.in_scope_host(url):
            continue
        seen.add(url)
        status, text = fetch_text(url)
        if not text:
            continue
        corpus_parts.append(text)
        forms.extend(extract_forms(text))

        for ju in script_srcs(url, text):
            if ju not in js_urls and scope.in_scope_host(ju):
                js_urls.add(ju)
                _, jtext = fetch_text(ju)
                if jtext:
                    corpus_parts.append(jtext)

        found = extract_urls(url, text)
        all_urls.update(found)
        if d < depth:
            seed_host = (urlsplit(seed).hostname or "").lower()
            for u in found:
                if (u not in seen and scope.in_scope_host(u)
                        and (urlsplit(u).hostname or "").lower() == seed_host
                        and not _is_asset(u)):
                    queue.append((u, d + 1))

    return {
        "corpus": "\n".join(corpus_parts),
        "pages": sorted(seen),
        "js_urls": sorted(js_urls),
        "urls": sorted(all_urls),
        "forms": forms,
    }


def _selftest():
    base = "https://app.test/home"
    html = (
        '<html><head><script src="/static/app.js"></script>'
        '<script src="https://cdn.test/x.js"></script></head><body>'
        '<a href="/account?id=5">acct</a> <a href="/about">about</a>'
        '<a href="https://app.test/orders?order_id=9&next=/x">orders</a>'
        '<a href="https://evil.test/out">ext</a>'
        '<img src="/logo.png">'
        '<form action="/login" method="post">'
        '<input name="username"><input name="password"></form>'
        '<a href="javascript:void(0)">x</a></body></html>'
    )
    appjs = ('fetch("/api/v1/profile");axios.get("/api/v1/orders");'
             'new URLSearchParams(location.search).get("token");'
             'xhr.open("GET","/api/v1/admin/users");var o={url:"/api/v1/settings"};')

    # URL extraction: absolute + relative resolved; externals kept; junk dropped
    urls = extract_urls(base, html)
    assert "https://app.test/account?id=5" in urls
    assert "https://app.test/about" in urls
    assert "https://evil.test/out" in urls
    assert not any(u.startswith("javascript") for u in urls)

    # endpoints from JS: paths + fetch/axios/xhr + url: key
    eps = extract_endpoints(appjs)
    for e in ("/api/v1/profile", "/api/v1/orders", "/api/v1/admin/users", "/api/v1/settings"):
        assert e in eps, (e, eps)

    # params from query strings, inputs, and searchParams.get
    params = set(extract_params(html)) | set(extract_params(appjs))
    for p in ("id", "order_id", "next", "username", "password", "token"):
        assert p in params, (p, params)

    # forms
    forms = extract_forms(html)
    assert forms and forms[0]["action"] == "/login" and forms[0]["method"] == "POST"
    assert forms[0]["inputs"] == ["password", "username"]

    # crawl: follows in-scope same-host links to depth 1, pulls in-scope JS,
    # skips the off-scope host and the image asset, respects scope.
    class Scope:
        def in_scope_host(self, u):
            return (urlsplit(u).hostname or "").endswith("app.test")
    pages = {
        "https://app.test/home": (200, html),
        "https://app.test/static/app.js": (200, appjs),
        "https://app.test/account?id=5": (200, '<a href="/account/settings">s</a>'),
        "https://app.test/about": (200, "<p>about</p>"),
        "https://app.test/orders?order_id=9&next=/x": (200, "<p>orders</p>"),
        "https://app.test/account/settings": (200, "<p>settings</p>"),
    }
    def fake_fetch(u):
        return pages.get(u, (404, ""))
    res = crawl("https://app.test/home", Scope(), fake_fetch, depth=1, max_pages=20)
    assert "https://app.test/static/app.js" in res["js_urls"]
    assert "https://cdn.test/x.js" not in res["js_urls"]           # out of scope
    assert "https://evil.test/out" not in res["pages"]             # never fetched
    assert "/api/v1/profile" in extract_endpoints(res["corpus"])   # JS corpus mined
    assert "https://app.test/about" in res["pages"]                # depth-1 followed
    # depth is bounded: a depth-2 page is discovered as a URL but not fetched
    assert "https://app.test/account/settings" not in res["pages"]

    # max_pages cap
    res2 = crawl("https://app.test/home", Scope(), fake_fetch, depth=5, max_pages=2)
    assert len(res2["pages"]) <= 2

    print("harvest.py self-test: PASS")


if __name__ == "__main__":
    _selftest()
