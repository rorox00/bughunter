# Hunt prompt

Launch `claude` inside this repo, then paste the prompt below and fill the
bracketed parts. Everything not stated here (scope gate, read-only default,
detection-not-exploitation, validation, confidentiality, the learning loop) is
already enforced by `CLAUDE.md` and the engine, so the prompt stays short.

## Template

```
SCOPE (the only authorization - touch nothing outside it):

In scope: <hosts/wildcards/CIDRs EXACTLY as the program lists them>
Out of scope: <exclusions, or none>
Start URL: <https://.../>

Create engagement.json from the SCOPE above (in_scope, out_of_scope, seeds - you may run python3 scripts/mkscope.py with these values), load it, and confirm the target is in-scope before any request. This scope is the ONLY authorization; never touch anything it doesn't allow, and never widen it.

<Black-box, or Deep authenticated pentest grey-box>. Credentials: <userA a@x/pw, userB b@x/pw (same level), or none - black-box>. Self-registration: <allowed / not allowed>.
Log in to each -> map authenticated endpoints -> if more than one account/role, test ACCESS CONTROL across them first (IDOR/BOLA/privesc, token/cookie/JWT swap) -> then business logic -> API flaws -> quick wins (secrets, misconfig, old APIs). Validate each finding through the gate; reproducible PoC + business impact. Keep checklist.md live. Rate default 30/sec - only if the program documents a lower limit, export BH_RATE_MIN=<req-per-minute> first; <all traffic via proxy / no proxy>; detection-not-exploitation, never exercise creds beyond proving access, read-only unless I approve intrusive.
```

## Filling it

- **Rate:** leave "default 30/sec" for most programs. Lower only if documented
  (10/sec → `export BH_RATE_MIN=600`; 80/min → `export BH_RATE_MIN=80`).
- **Proxy:** write "all traffic via proxy" + `export BH_PROXY=...` only if the
  program requires Burp/VPN; otherwise "no proxy".
- **Black-box:** delete the credentials line and the "Log in to each ->" clause;
  it tests only the unauthenticated surface.

## Example (black-box, default rate)

```
SCOPE (the only authorization - touch nothing outside it):

In scope: payments.target.com
Out of scope: none
Start URL: https://payments.target.com/

Create engagement.json from the SCOPE above (you may run python3 scripts/mkscope.py with these values), load it, and confirm the target is in-scope before any request. This scope is the ONLY authorization; never touch anything it doesn't allow, and never widen it.

Black-box. Credentials: none. Self-registration: not allowed.
Recon -> map/rank -> business logic -> API flaws -> quick wins (secrets, misconfig, old APIs). Validate each finding through the gate; reproducible PoC + business impact. Keep checklist.md live. Rate default 30/sec; no proxy; detection-not-exploitation, read-only unless I approve intrusive.
```

## Overnight batch (several apps, unattended)

Prepend: "UNATTENDED, I'm away ~6h. Do NOT wait for input. For EACH app below in
order: run scripts/mkscope.py for that app only, run the full flow, save findings,
reset scope, next. Intrusive stays OFF." Then list each app's SCOPE + access block.
