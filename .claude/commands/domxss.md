---
description: Confirm DOM/reflected XSS in a real headless browser — fires canary payloads into params + URL fragment and only reports when the browser executes them.
argument-hint: <url> [param,param]
---

Goal: prove (or refute) XSS at the URL in **$ARGUMENTS** by actually executing it
in a browser, not by eyeballing reflection. Reflected-XSS guesses see a payload
echoed in HTML but can't tell whether it *ran* — CSP, framework auto-escaping, or
a sink that never reaches `eval`/`innerHTML` all silently kill it. The harness
drives headless Chromium, fires a uniquely-tagged payload through each query
parameter **and** each URL-fragment key, and reports only when the browser fires
the canary (via a hooked sink or an `alert`/`prompt`/`confirm` dialog).

Steps:

1. Confirm the URL's host is in the active engagement scope (deny-wins). If not, STOP.
2. Run the harness (scope- and proxy-gated in code; honours `BH_PROXY`/`BH_RATE_MIN`):
   ```bash
   python3 -m engine.verify.dom_xss_harness "<url>" [--params q,name,redirect] [--shot evidence/domxss.png] [--json]
   ```
   - It injects into every `?query` param **and** every `#fragment` key. Fragment
     DOM XSS never reaches the server, so server-side checks miss it — add more
     points with `--params`.
3. Read the verdict:
   - `[CONFIRMED]` — the canary **executed**. JS ran. This passes triage on its
     own (execution is proven); `--shot` captured the screenshot for `/report`.
   - `[POSSIBLE]` — reflected into the DOM but did **not** execute (likely
     CSP/escaping). A manual lead, not a finding on its own.
4. Record the param, vector, and triggering URL to the engagement `evidence/`.

Requires Playwright (optional dep): `pip install playwright && playwright install chromium`.
If it is absent the harness exits cleanly with a hint — the rest of the engine is
unaffected, and the verify phase simply SKIPS XSS (falls back to manual judgment).

Read-only, in-scope only. Only GET URLs with payloads in the query/fragment are
navigated — no forms, no bodies, no state change.
