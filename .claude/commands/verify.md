---
description: Re-prove the active engagement's findings with the deterministic verifier layer (discovery→verify split).
---

Goal: separate DISCOVERY from PROOF. The hunt phase produces candidates; a
deterministic verifier in `engine/verify/` must reproduce each one before it is
reported. This cuts false positives (a candidate that doesn't reproduce is
dropped) and catches real bugs a model was unsure about (a candidate that *does*
reproduce is promoted).

Steps:

1. Operate on the most recent engagement under `~/.bughunter-engagements/`. If
   none is active, point the user to /pentest or /target and stop.
2. For each finding whose class has a verifier, run it against the finding's
   URL/param, scope-gated in code. Deterministic verifiers available:
   - `xss` / `csti` → headless-browser execution oracle (canary must run).
   - `idor` / `bola` → two-identity cross-tenant differential (attacker reads
     victim marker AND unauth control denied). Needs `attacker_headers` +
     `victim_marker`.
   - `ssrf` / `xxe` / `rce` / `log4shell` (blind) → OOB callback oracle: plant
     `payloads_for()` markers, poll `oast.py`, confirm only on a callback.
   - `open-redirect` → 3xx whose Location resolves to an attacker host.
   - `auth-bypass` → anon request returns 200 + a privileged `success_marker`.
   - `sensitive-file` / `secret` → 200 + body matches a secret pattern (masked).
   - `sqli` → error-signature oracle, else time-based with fully-separated
     timing distributions. Needs `param`.
   - `cors` → reflects an attacker `Origin` in ACAO (critical with
     `Access-Control-Allow-Credentials: true`).
   - `jwt` → offline token weakness: guessable HMAC secret (forgeable) or
     `alg:none` (flagged to test live). Needs `jwt`.
   - `crlf` / `header-injection` → an injected CRLF payload produces a marker
     header/cookie in the response. Needs `param`.
   Classes without a verifier fall back to the triage-validation 7-Question gate.
3. Apply the verdict: `confirmed` → keep/promote; `rejected` → drop (even if the
   model had said confirmed); `skipped` (tool absent / no URL) → fall back to the
   existing judgment. Record the verdict on each finding.
4. Re-run /report so the write-up reflects only reproduced findings.

This is the same pass the engine runs automatically in its `validate` phase —
use this command to re-verify after installing Playwright or editing a finding's
URL/params. Read-only, in-scope only.
