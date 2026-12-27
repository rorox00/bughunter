#!/usr/bin/env bash
# scripts/cloud_recon.sh
# cloud_recon.sh — bughunter-lite COLLECTION-ONLY cloud-asset + origin-IP OSINT.
#
# Finds publicly exposed cloud storage (S3/Azure/GCP) and CDN-bypassed origin
# IPs by ORG KEYWORD, not by in-scope host — so it is OSINT, not a scope action.
# NOTHING here is auto-tested: every discovered asset/IP must be confirmed
# IN-SCOPE (scope.py deny-wins) before it is touched. Each tool is optional and
# skipped if absent.
#
# Usage:
#   cloud_recon.sh <keyword> <outdir> [domain-for-origin-bypass]
#   BH_CLOUD_S3ONLY=1 cloud_recon.sh acme out/        # buckets only
set -euo pipefail

have() { command -v "$1" >/dev/null 2>&1; }

if [ "$#" -lt 2 ]; then
  echo "usage: $0 <keyword> <outdir> [domain-for-origin-bypass]" >&2
  exit 2
fi

KW="$1"
OUT="$2"
DOMAIN="${3:-}"
mkdir -p "$OUT"
: > "$OUT/cloud.txt"

echo "[*] cloud_recon keyword=$KW out=$OUT"
echo "[!] OSINT only — validate every result against the engagement scope before testing."

# 1 multi-cloud bucket/asset OSINT (AWS/Azure/GCP) ------------------------
if have cloud_enum; then
  cloud_enum -k "$KW" -l "$OUT/cloud_enum.txt" >/dev/null 2>&1 || true
  [ -f "$OUT/cloud_enum.txt" ] && cat "$OUT/cloud_enum.txt" >> "$OUT/cloud.txt" || true
else
  echo "[skip] cloud_enum not found (initstring/cloud_enum)"
fi

# 2 S3 bucket enumeration + permission read -------------------------------
if [ "${BH_CLOUD_CFONLY:-0}" != "1" ]; then
  if have s3scanner; then
    # newer CLI: s3scanner scan -bucket <name>
    s3scanner scan -bucket "$KW" >> "$OUT/cloud.txt" 2>/dev/null \
      || s3scanner -bucket "$KW" >> "$OUT/cloud.txt" 2>/dev/null || true
  else
    echo "[skip] s3scanner not found (sa7mon/S3Scanner)"
  fi
fi

# 3 CloudFlare/CDN origin-IP via DNS history ------------------------------
if [ "${BH_CLOUD_S3ONLY:-0}" != "1" ] && [ -n "$DOMAIN" ]; then
  if have cloudfail; then
    cloudfail --target "$DOMAIN" >> "$OUT/cloud.txt" 2>/dev/null || true
  else
    echo "[skip] cloudfail not found (m0rtem/CloudFail) — origin-IP bypass skipped"
  fi
fi

n="$( [ -f "$OUT/cloud.txt" ] && wc -l < "$OUT/cloud.txt" | tr -d ' ' || echo 0 )"
echo "[*] cloud assets/lines -> $OUT/cloud.txt ($n). Confirm IN-SCOPE before any test."
echo "[*] done."
