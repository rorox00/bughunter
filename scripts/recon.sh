#!/usr/bin/env bash
# scripts/recon.sh
# recon.sh — bughunter-lite COLLECTION-ONLY recon for ONE authorized domain.
# Scope is enforced later in Python (deny-wins); this script only collects.
# Usage: recon.sh <domain> <outdir>
set -euo pipefail

UA="${BH_UA:-bughunter-lite/0.2 (+authorized-testing)}"
# Per-engagement program UA tag (BH_UA_TAG); appended once if set, else none.
_uatag="${BH_UA_TAG:-}"
if [ -n "$_uatag" ]; then
  _needle="$(printf '%s' "$_uatag" | awk '{$1=$1};1')"
  printf '%s' "$UA" | grep -qF -- "$_needle" || UA="$UA$_uatag"
fi
# Per-minute request cap for target-touching tools (BH_RATE_MIN; default 120).
RLM="${BH_RATE_MIN:-0}"; case "$RLM" in ''|*[!0-9]*) RLM=0 ;; esac
[ "$RLM" -gt 0 ] || RLM=120

if [ "$#" -ne 2 ]; then
  echo "usage: $0 <domain> <outdir>" >&2
  exit 2
fi

DOMAIN="$1"
OUT="$2"
mkdir -p "$OUT"

# Gate every tool: a missing one is skipped, not fatal.
have() { command -v "$1" >/dev/null 2>&1; }

# Append stdin to a file with dedup: prefer anew, else sort -u in place.
append_to() {
  local f="$1"
  touch "$f"
  if have anew; then
    anew "$f"
  else
    local tmp
    tmp="$(mktemp)"
    cat - "$f" | sort -u > "$tmp"
    mv "$tmp" "$f"
  fi
}

count() { if [ -f "$1" ]; then wc -l < "$1" | tr -d ' '; else echo 0; fi; }

echo "[*] recon.sh target=$DOMAIN out=$OUT"

# 1 subdomains (multi-source: subfinder + crt.sh + assetfinder) ----------
touch "$OUT/subs.txt"
_dom_re="$(printf '%s' "$DOMAIN" | sed 's/\./\\./g')"
if have subfinder; then
  subfinder -d "$DOMAIN" -all -silent | append_to "$OUT/subs.txt" || true
else
  echo "[skip] subfinder not found"
fi

# crt.sh certificate transparency — passive, no API key.
if have curl; then
  curl -sS -m 60 --retry 2 -A "$UA" "https://crt.sh/?q=%25.${DOMAIN}&output=json" 2>/dev/null \
    | { if have jq; then jq -r '.[].name_value' 2>/dev/null; \
        else grep -oE '"name_value":"[^"]+"' | cut -d'"' -f4; fi; } \
    | tr 'A-Z' 'a-z' | sed 's/\*\.//g' | tr -d '"' \
    | grep -iE "(^|\.)${_dom_re}\$" | append_to "$OUT/subs.txt" || true
else
  echo "[skip] curl not found (crt.sh)"
fi

# assetfinder — passive sources beyond subfinder.
if have assetfinder; then
  assetfinder --subs-only "$DOMAIN" 2>/dev/null | grep -iE "(^|\.)${_dom_re}\$" \
    | append_to "$OUT/subs.txt" || true
else
  echo "[skip] assetfinder not found"
fi

# 2 live hosts + fingerprint ---------------------------------------------
# Build the candidate list on disk first: a pipe into httpx can SIGPIPE under
# set -o pipefail, whereas feeding a file with -list is deterministic.
{ cat "$OUT/subs.txt" 2>/dev/null || true; echo "$DOMAIN"; } | sort -u > "$OUT/candidates.txt"
if have httpx; then
  # Compliance: -rlm $RLM (from BH_RATE_MIN) caps requests/MINUTE; route via proxy if set.
  httpx -list "$OUT/candidates.txt" -silent -json -sc -title -td -ip -cdn -rlm "$RLM" \
    ${BH_PROXY:+-proxy "$BH_PROXY"} -H "User-Agent: $UA" -o "$OUT/live.jsonl" || true
  if have jq; then
    jq -r '.url' "$OUT/live.jsonl" 2>/dev/null | sort -u > "$OUT/live.txt" || true
  else
    echo "[skip] jq not found — deriving live.txt without it"
    grep -oE '"url":"[^"]+"' "$OUT/live.jsonl" 2>/dev/null | cut -d'"' -f4 | sort -u > "$OUT/live.txt" || true
  fi
else
  echo "[skip] httpx not found"; touch "$OUT/live.jsonl"
  cp "$OUT/candidates.txt" "$OUT/live.txt"
fi

# 3 URL collection (merge all into urls.txt) ------------------------------
touch "$OUT/urls.txt"
if have curl; then
  curl -sS -m 120 --retry 2 -A "$UA" \
    "https://web.archive.org/cdx/search/cdx?url=*.${DOMAIN}/*&output=text&fl=original&collapse=urlkey" \
    | append_to "$OUT/urls.txt" || true
else
  echo "[skip] curl not found"
fi

if have gau; then
  gau --subs "$DOMAIN" --threads 5 | append_to "$OUT/urls.txt" || true
else
  echo "[skip] gau not found"
fi

if have waymore; then
  waymore -i "$DOMAIN" -mode U -oU "$OUT/urls_waymore.txt" \
    && cat "$OUT/urls_waymore.txt" | append_to "$OUT/urls.txt" || true
else
  echo "[skip] waymore not found"
fi

if have katana; then
  # Compliance: -rlm $RLM (from BH_RATE_MIN) caps requests/MINUTE; route via proxy if set.
  katana -list "$OUT/live.txt" -jc -kf all -d 3 -c 5 -rlm "$RLM" -silent \
    ${BH_PROXY:+-proxy "$BH_PROXY"} -H "User-Agent: $UA" \
    | append_to "$OUT/urls.txt" || true
else
  echo "[skip] katana not found"
fi

# static-noise trim (KEEP .js) — drop binary/font/media/style noise early so
# gf, unfurl and the JS hand-off below work on a cleaner URL set.
if [ -s "$OUT/urls.txt" ]; then
  grep -viE '\.(png|jpe?g|gif|svg|woff2?|ttf|ico|css|mp4|webm|avi|webp)(\?|$)' "$OUT/urls.txt" > "$OUT/urls.clean" || true
  mv "$OUT/urls.clean" "$OUT/urls.txt"
fi

# 4 gf "statistically vulnerable" sorting ---------------------------------
if have gf; then
  for p in redirect ssrf sqli xss lfi idor rce ; do
    gf "$p" < "$OUT/urls.txt" > "$OUT/gf_$p.txt" 2>/dev/null || true
  done
else
  echo "[skip] gf not found"
fi

# 5 parameters (passive keys + active hidden-param discovery) -------------
touch "$OUT/params.txt"
# 5a passive: parameter keys already present in collected URLs.
if have unfurl; then
  cat "$OUT/urls.txt" | unfurl --unique keys | append_to "$OUT/params.txt" || true
else
  echo "[skip] unfurl not found"
fi

# 5b active hidden-parameter discovery (arjun, or x8 fallback). Finds params
# the app accepts but never links — gold for IDOR/SSRF/LFI/redirect. Discovered
# params merge into params.txt, so they become hunt candidates automatically.
# Disable with BH_PARAM_DISCOVERY=0. Rate-capped from BH_RATE_MIN; routed via
# BH_PROXY (arjun honours HTTP(S)_PROXY env).
if [ "${BH_PARAM_DISCOVERY:-1}" = "1" ]; then
  _delay=$(( RLM > 0 ? 60 / RLM : 1 )); [ "$_delay" -ge 1 ] || _delay=1
  _cap="${BH_PARAM_MAXURLS:-25}"
  { cat "$OUT/live.txt" 2>/dev/null || true
    grep -iE '/(api|v[0-9]+|graphql|rest|ajax|action|account|user|order|admin|search|file|download)' \
      "$OUT/urls.txt" 2>/dev/null || true; } | sort -u | head -n "$_cap" > "$OUT/param_targets.txt" || true

  if have arjun && [ -s "$OUT/param_targets.txt" ]; then
    ${BH_PROXY:+env HTTPS_PROXY="$BH_PROXY" HTTP_PROXY="$BH_PROXY"} \
      arjun -i "$OUT/param_targets.txt" -m GET -T 1 -d "$_delay" \
      -oJ "$OUT/arjun.json" 2>/dev/null || true
    if [ -f "$OUT/arjun.json" ]; then
      if have jq; then
        jq -r '.[].params[]? // (.[] | .params[]?) // empty' "$OUT/arjun.json" 2>/dev/null \
          | append_to "$OUT/params.txt" || true
      else
        grep -oE '"[A-Za-z0-9_.-]+"' "$OUT/arjun.json" | tr -d '"' | append_to "$OUT/params.txt" || true
      fi
    fi
  elif have x8 && [ -s "$OUT/param_targets.txt" ] && [ -n "${BH_PARAM_WORDLIST:-}" ] && [ -f "${BH_PARAM_WORDLIST:-/nonexistent}" ]; then
    while IFS= read -r u; do
      x8 -u "$u" -w "$BH_PARAM_WORDLIST" -d "$_delay" 2>/dev/null \
        | grep -oE '[?&][A-Za-z0-9_.-]+=' | tr -d '?&=' | append_to "$OUT/params.txt" || true
    done < "$OUT/param_targets.txt"
  else
    echo "[skip] hidden-param discovery (need arjun, or x8 + BH_PARAM_WORDLIST, and candidate endpoints)"
  fi
fi

# 6 JS discovery hand-off -------------------------------------------------
touch "$OUT/jsfiles.txt"
grep -iE '\.js(\?|$)' "$OUT/urls.txt" | append_to "$OUT/jsfiles.txt" || true
if have subjs; then
  cat "$OUT/live.txt" | subjs | append_to "$OUT/jsfiles.txt" || true
else
  echo "[skip] subjs not found"
fi

# counts summary ----------------------------------------------------------
echo
echo "[*] recon.sh summary for $DOMAIN"
printf '    %-12s %s\n' "subs"    "$(count "$OUT/subs.txt")"
printf '    %-12s %s\n' "live"    "$(count "$OUT/live.txt")"
printf '    %-12s %s\n' "urls"    "$(count "$OUT/urls.txt")"
printf '    %-12s %s\n' "params"  "$(count "$OUT/params.txt")"
printf '    %-12s %s\n' "jsfiles" "$(count "$OUT/jsfiles.txt")"
for p in redirect ssrf sqli xss lfi idor rce ; do
  [ -f "$OUT/gf_$p.txt" ] && printf '    %-12s %s\n' "gf_$p" "$(count "$OUT/gf_$p.txt")"
done
echo "[*] done."
