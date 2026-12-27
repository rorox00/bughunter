# Project notes — bughunter (handoff summary)

A model-agnostic, operator-in-the-loop bug-bounty / pentest engine. Safety is
enforced in **code**, not prompts. This doc is the orientation for anyone (or any
Claude account) picking the project up.

## Two repos

- **`rorox00/bughunter`** (this repo) — the reusable, multi-program version. Use
  this for any program. Program rules live in `profiles/`; default rate 30/sec.
- **`rorox00/bughunter-lite`** — frozen to ONE govtech program (80/min,
  ` YWH- tester ` UA tag, Burp+VPN hardcoded). Left as-is; don't reuse for other
  programs. `bughunter` is the generalized successor.

## What it does

Deterministic pipeline: **recon → map → rank → hunt → validate → report**, driven
by the `hunt-orchestrator` skill. Recon/scan tools are wrapped so every request
is scope-checked and rate-capped in code. The LLM is the "agent" that works the
methodology; the engine does the deterministic, safety-critical parts.

## Layout

- `engine/` — pure-stdlib Python, each module has an offline self-test:
  - `scope.py` deny-wins allowlist · `transport.py` scope-gated HTTP + rate
    throttle · `store.py` SQLite evidence · `sanitize.py` token-safe summaries ·
    `diffr.py` response diffing · `replay.py` cross-session authz · `recon.py`
    adapter over the bash tools · `oast.py` interactsh · `toolbridge.py`
    ffuf/nuclei (scope-guarded) · `skill_map.py` surface→skill routing ·
    `agent.py` the one LLM seam (claude/openai backends) · `engine.py`
    orchestrator (writes checklist.md/arsenal.md/report.md) · `knowledge.py`
    cross-engagement memory · `payloads.py` context-aware payload library ·
    `harvest.py` URL/endpoint/param/form extractors + scope-gated shallow crawler
    (the deep stdlib recon path).
  - `engine/verify/` — **deterministic verifier layer** (discovery→verify split),
    one differential oracle per class, all scope-gated via `base.fetch`:
    `base.py` result type + scoped-fetch/set_param/timing helpers ·
    `dom_xss_harness.py` + `xss.py` real-browser XSS execution oracle (Playwright
    optional) · `idor.py` two-identity cross-tenant read · `oob.py` SSRF/XXE/RCE/
    Log4Shell interactsh callback (pairs with `oast.py`) · `redirect.py` Location
    oracle · `auth_bypass.py` anon-vs-protected · `sensitive_file.py` secret-
    content oracle · `sqli.py` error-signature + separated-timing · `cors.py`
    reflected-origin+credentials · `jwt.py` offline weak-secret/alg:none ·
    `crlf.py` injected-header reflection · `__init__.py` registry. Pure parts
    self-tested offline; no verifier confirms without proof.
- `skills/` — `hunt-orchestrator` (brain) + ~32 `hunt-*` technique skills +
  `triage-validation` (7-question gate) + `review` + `js-analyze` +
  `content-discovery-wordlist` + `lessons-learned`.
- `scripts/` — `recon.sh` (multi-source subs: subfinder + crt.sh + assetfinder;
  URL collection; gf; passive params + active hidden-param discovery via
  arjun/x8 feeding `params.txt`), `jsdiscover.sh`, `jsanalyze.sh` (collection),
  `cloud_recon.sh` (OSINT S3/Azure/GCP + CloudFlare origin-IP, scope-validated
  before use), `with-profile.sh`, `mkscope.py`, `setup.sh`, `install.sh`,
  `lint_skills.py`, `demo_local.py`.
- `profiles/` — per-program `<name>.env` + `<name>-rules.md`. Ships `default`.
- `knowledge/` — `playbook.jsonl` cross-engagement lessons (generalized only).
- `.claude/commands/` — `/pentest /recon /hunt /status /findings /report
  /target /progress /domxss /verify /param-discover /cloud-recon`.
- `CLAUDE.md` / `AGENTS.md` — the always-on operating rules (identical copies).

## Key design decisions

- **Safety in code**: scope deny-wins (`scope.py`), read-only by default,
  scope re-checked on every redirect, out-of-scope dropped before any request.
- **Discovery → verify split** (`engine/verify/`): the model/scanners discover
  candidates; a deterministic verifier must reproduce one before it is reported.
  `confirmed` promotes (recall), `rejected` drops (precision), `skipped` falls
  back to model judgment. XSS uses a real headless browser so execution is
  PROVEN, and fragment/DOM XSS (invisible to server-side checks) is caught.
- **Everything configurable per program via a profile** — nothing program-
  specific is hardcoded:
  - `BH_RATE_MIN` (req/MINUTE) → session throttle + every tool's rate derive
    from it. Default profile = `1800` (**30/sec**). Lower per program.
  - `BH_UA_TAG` → mandatory UA token force-appended to every request (empty =
    none; idempotent).
  - `BH_PROXY` → route all target traffic through Burp; `BH_RULES` → the
    program's binding rules file.
- **Cross-engagement learning (wired into the engine)**: the `hunt` phase primes
  each candidate with `knowledge.relevant()` lessons matched to its class; a new
  `learn` phase turns this session's verifier outcomes into generalized lessons
  via `knowledge.lessons_from_run()` (deterministic/template-driven) and appends
  them to `knowledge/playbook.jsonl`. The `lessons-learned` skill adds free-form
  insights. A sanitizer **refuses any target data** (hosts/URLs/IPs/emails/
  secrets), so one program's data never crosses into another — only generalized
  tradecraft is kept.
- **Confidentiality**: findings stay local; for programs that forbid third-party
  AI, use a local/no-log model (`BH_BACKEND=openai` + local `OPENAI_BASE_URL`).

## How to run

See `docs/RUNNING.md` (setup + commands + knobs) and `docs/HUNT-PROMPT.md` (the
fill-in prompt to paste into Claude Code).

## Status

Complete and validated: all engine + verify self-tests pass (incl. the new
`payloads.py` and `engine/verify/*`), skills lint clean, all scripts `bash -n`
clean, offline `--mock` run works end-to-end, and the discovery→verify wiring is
proven (promote/reject/fallback). `main` is current.

## Open items / ideas (not done)

- Optional per-program isolated knowledge store (`BH_KNOWLEDGE=knowledge/<prog>.jsonl`).
- Optional `--distill` hook in `engine.py` to auto-prompt lesson capture at end.
- README.md and CI (run self-tests + lint on push) were discussed but not added.
