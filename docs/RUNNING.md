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

## Cross-engagement learning

The agent reads prior generalized lessons at the start and writes new ones at the
end (`knowledge/playbook.jsonl`, managed by `engine/knowledge.py` + the
`lessons-learned` skill). A sanitizer refuses any target data, so lessons are safe
to keep. To carry lessons to the next run/machine, commit them:

```bash
git add knowledge/playbook.jsonl && git commit -m "lessons" && git push
```

## Moving to another machine or Claude account

Everything lives in this GitHub repo, not in any one Claude account. On a new
box / account: connect to the same GitHub account, clone, `setup.sh`, run. Done.
