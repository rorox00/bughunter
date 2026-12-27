---
description: Discover hidden HTTP parameters on in-scope endpoints (arjun/x8) and feed them into the hunt. Hidden params are gold for IDOR/SSRF/LFI/redirect/authz.
argument-hint: [url-or-engagement]
---

Goal: find parameters the app accepts but never links — a hidden `id`, `user`,
`redirect`, `file`, `debug` often unlocks the real surface and the best bugs.

Steps:

1. Operate on the active engagement (most recent under `~/.bughunter-engagements/`)
   or the URL in **$ARGUMENTS**. Confirm the host is in scope (deny-wins); if not, STOP.
2. Run discovery, rate-capped from `BH_RATE_MIN` and routed via `BH_PROXY`:
   ```bash
   # part of the recon pipeline (runs by default; disable with BH_PARAM_DISCOVERY=0)
   scripts/recon.sh <domain> <outdir>
   # or standalone against one URL:
   arjun -u "<in-scope-url>" -m GET -T 1 -d <delay> -oJ out/arjun.json
   ```
   Caps: `BH_PARAM_MAXURLS` (default 25 endpoints), `BH_PARAM_WORDLIST` (for x8).
3. Discovered names are merged into the engagement's `params.txt`, so `skill_map`
   turns them into ranked hunt candidates automatically — then `/hunt` them
   (IDOR/SSRF/LFI/redirect first).

Read-only, in-scope only. Non-destructive GET probing; never exceeds the rate cap.
