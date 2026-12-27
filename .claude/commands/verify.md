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
2. For each finding whose class has a verifier (see below), run it against the
   finding's URL/param, scope-gated in code:
   - `xss` / `hunt-xss-*` / `csti` → headless-browser execution oracle
     (`engine/verify/xss.py` → `dom_xss_harness`). Others fall back to the
     triage-validation gate (manual 7-Question).
3. Apply the verdict: `confirmed` → keep/promote; `rejected` → drop (even if the
   model had said confirmed); `skipped` (tool absent / no URL) → fall back to the
   existing judgment. Record the verdict on each finding.
4. Re-run /report so the write-up reflects only reproduced findings.

This is the same pass the engine runs automatically in its `validate` phase —
use this command to re-verify after installing Playwright or editing a finding's
URL/params. Read-only, in-scope only.
