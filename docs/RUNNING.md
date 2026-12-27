# Running bughunter

A profile-driven, model-agnostic, operator-in-the-loop hunting framework. Program
rules live in `profiles/`; the engine/skills are program-neutral. Default request
rate is **30/sec** (`BH_RATE_MIN=1800`) — lower it per program.

## One-time setup (per machine)

```bash
git clone https://github.com/rorox00/bughunter
cd bughunter
bash scripts/setup.sh          # subfinder, httpx, katana, ffuf, nuclei, gau, interactsh, jq, ...
exec $SHELL                    # reload PATH, then: which httpx nuclei ffuf
# install the Claude Code CLI too (see Anthropic docs)
```

## Every hunt

```bash
cd bughunter
eval "$(scripts/with-profile.sh default)"   # loads BH_RATE_MIN etc.
claude                                        # start Claude Code in the repo, then paste the hunt prompt
```

See `docs/HUNT-PROMPT.md` for the prompt to paste.

## Offline sanity check (no network, no LLM, no cost)

```bash
scripts/with-profile.sh default python3 engine/engine.py --scope engagement.example.json --hunt --mock
```

## Knobs (override before hunting, or bake into a profile)

| Need | Command |
|---|---|
| Lower rate (e.g. 10/sec) | `export BH_RATE_MIN=600`  (req per **minute**) |
| Route via Burp | `export BH_PROXY=http://127.0.0.1:8080` |
| Mandatory UA tag | `export BH_UA_TAG=" token "` |
| New program profile | `cp profiles/default.env profiles/<name>.env` → edit → `scripts/with-profile.sh <name> ...` |

## Automated engine run (engine calls the model per candidate)

```bash
export BH_BACKEND=claude     # or BH_BACKEND=openai + OPENAI_BASE_URL for a local/no-log model
scripts/with-profile.sh default python3 engine/engine.py --scope engagement.json --hunt
```

## Deterministic verifier layer (discovery → verify)

The engine's `validate` phase no longer trusts the model's "confirmed" flag
blindly. For any finding whose class has a verifier in `engine/verify/`, a
deterministic check must reproduce it: `confirmed` promotes it (even if the model
was unsure — recall), `rejected` drops it (even if the model said yes —
precision), `skipped` falls back to the model's judgment. Scope is enforced in
code before any check runs; mock runs do no verification (stay offline).

Verifiers available (each a differential oracle; others fall back to manual
triage): **xss** (real-browser canary execution), **idor/bola** (two-identity
cross-tenant read + unauth control), **ssrf/xxe/rce/log4shell** (OOB callback via
`oast.py`), **open-redirect** (Location→attacker host), **auth-bypass** (anon 200
+ privileged marker), **sensitive-file** (200 + secret pattern, masked), **sqli**
(error-signature or fully-separated timing), **cors** (reflected attacker origin
+ credentials), **jwt** (offline weak-secret / alg:none), **crlf** (injected
header reflected into the response). The XSS one fires a unique canary into every
query param and URL fragment and reports only when the browser actually executes
it — catching DOM/fragment XSS the HTTP layer can't see.

## Recon depth (endpoint / parameter / URL gathering)

With the external toolchain (subfinder/httpx/gau/katana/…) the bash pipeline runs
as before. With NO tools installed, the stdlib path now does a scope-gated
shallow crawl (`engine/harvest.py`) instead of a single-page fetch: it follows
in-scope same-host links, pulls in in-scope `<script src>`, and mines the combined
HTML+JS corpus for URLs, API endpoints (fetch/axios/XHR/`url:` keys), parameters
(query keys, form inputs, `searchParams.get`) and forms. Tunables:

```bash
export BH_RECON_DEPTH=1        # link-follow depth (default 1)
export BH_RECON_MAXPAGES=20    # page cap per seed (default 20)
```

All crawl traffic goes through the scope gate + rate throttle + UA tag.

With the toolchain, `scripts/recon.sh` also now:
- enumerates subdomains from **three** sources — `subfinder` + **crt.sh** (cert
  transparency, no API key) + `assetfinder`;
- runs **active hidden-parameter discovery** (`arjun`, or `x8` + `BH_PARAM_WORDLIST`)
  on a capped set of live/API endpoints and **merges discovered params into
  `params.txt`**, so `skill_map` turns them into ranked hunt candidates
  automatically. Knobs: `BH_PARAM_DISCOVERY=0` to disable, `BH_PARAM_MAXURLS`
  (default 25). Rate-capped from `BH_RATE_MIN`; routed via `BH_PROXY`.

Cloud/OSINT (separate, keyword-based — results are NOT in scope until you
confirm them):

```bash
scripts/cloud_recon.sh <org-keyword> <outdir> [domain]   # S3/Azure/GCP + origin IP
```

```bash
pip install playwright && playwright install chromium   # optional, XSS only
python3 -m engine.verify.dom_xss_harness "https://app.target/s?q=1" --params q --shot evidence/xss.png
python3 -m engine.payloads --type xss --waf               # inspect the payload library
```

Without Playwright the XSS check skips cleanly; nothing else changes.

## Cross-engagement learning

Learning is now wired into the engine itself, so every `--hunt` session learns
with no model involvement:

- **Prime (read):** `hunt` loads `knowledge.relevant(classes=...)` and injects the
  matching prior lessons into each candidate's task — the agent starts each class
  already knowing what worked and what was a false positive last time.
- **Learn (write):** a new `learn` phase turns THIS session's verifier outcomes
  into generalized lessons via `knowledge.lessons_from_run()` — deterministic and
  template-driven (only the class, verifier status, and a whitelisted mechanism
  token are used), so a lesson can carry no target data. The `knowledge.py`
  sanitizer is a second gate. Lessons append to `knowledge/playbook.jsonl`.

So a confirmed fragment-DOM-XSS this week becomes "always test #fragment keys"
next week; a rejected timing probe becomes "overlapping distributions = no SQLi".
Priming is also **stack-aware**: detected tech (nextjs/react/graphql/…) both tags
new stack lessons and filters which lessons are recalled, so a Next.js engagement
is primed with Next.js tradecraft. The `lessons-learned` skill still lets the
agent add free-form insights by hand.
A sanitizer refuses any target data, so lessons are safe to keep. To carry lessons
to the next run/machine, commit them:

```bash
git add knowledge/playbook.jsonl && git commit -m "lessons" && git push
```

## Moving to another machine or Claude account

Everything lives in this GitHub repo, not in any one Claude account. On a new
box / account: connect to the same GitHub account, clone, `setup.sh`, run. Done.
