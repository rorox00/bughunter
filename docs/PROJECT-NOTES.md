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
    cross-engagement memory.
- `skills/` — `hunt-orchestrator` (brain) + ~32 `hunt-*` technique skills +
  `triage-validation` (7-question gate) + `review` + `js-analyze` +
  `content-discovery-wordlist` + `lessons-learned`.
- `scripts/` — `recon.sh`, `jsdiscover.sh`, `jsanalyze.sh` (collection),
  `with-profile.sh` (run under a profile), `mkscope.py` (build engagement.json
  verbatim), `setup.sh` (install toolchain), `install.sh`, `lint_skills.py`,
  `demo_local.py` (live self-proof).
- `profiles/` — per-program `<name>.env` + `<name>-rules.md`. Ships `default`.
- `knowledge/` — `playbook.jsonl` cross-engagement lessons (generalized only).
- `.claude/commands/` — `/pentest /recon /hunt /status /findings /report
  /target /progress`.
- `CLAUDE.md` / `AGENTS.md` — the always-on operating rules (identical copies).

## Key design decisions

- **Safety in code**: scope deny-wins (`scope.py`), read-only by default,
  scope re-checked on every redirect, out-of-scope dropped before any request.
- **Everything configurable per program via a profile** — nothing program-
  specific is hardcoded:
  - `BH_RATE_MIN` (req/MINUTE) → session throttle + every tool's rate derive
    from it. Default profile = `1800` (**30/sec**). Lower per program.
  - `BH_UA_TAG` → mandatory UA token force-appended to every request (empty =
    none; idempotent).
  - `BH_PROXY` → route all target traffic through Burp; `BH_RULES` → the
    program's binding rules file.
- **Cross-engagement learning**: `knowledge.py` + `lessons-learned` skill. Reads
  relevant past lessons at the start, writes new ones at the end. A sanitizer
  **refuses any target data** (hosts/URLs/IPs/emails/secrets), so one program's
  data never crosses into another — only generalized tradecraft is kept.
- **Confidentiality**: findings stay local; for programs that forbid third-party
  AI, use a local/no-log model (`BH_BACKEND=openai` + local `OPENAI_BASE_URL`).

## How to run

See `docs/RUNNING.md` (setup + commands + knobs) and `docs/HUNT-PROMPT.md` (the
fill-in prompt to paste into Claude Code).

## Status

Complete and validated: 13/13 engine self-tests pass, 38 skills lint clean, all
scripts `bash -n` clean, offline `--mock` run works end-to-end. `main` is current.

## Open items / ideas (not done)

- Optional per-program isolated knowledge store (`BH_KNOWLEDGE=knowledge/<prog>.jsonl`).
- Optional `--distill` hook in `engine.py` to auto-prompt lesson capture at end.
- README.md and CI (run self-tests + lint on push) were discussed but not added.
