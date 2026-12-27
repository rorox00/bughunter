---
description: OSINT discovery of exposed cloud storage (S3/Azure/GCP) and CDN-bypassed origin IPs by org keyword. Collection only — validate each result against scope before testing.
argument-hint: <keyword> [domain]
---

Goal: surface publicly exposed cloud assets and origin IPs an org may not realise
are reachable. This is **OSINT by keyword**, not a scope action — discovered
assets are NOT in scope by default.

Steps:

1. Take the org keyword (and optional domain for origin-IP bypass) from **$ARGUMENTS**.
2. Run the collector:
   ```bash
   scripts/cloud_recon.sh <keyword> <outdir> [domain]
   # flags: BH_CLOUD_S3ONLY=1 (buckets only) · BH_CLOUD_CFONLY=1 (origin-IP only)
   ```
   Wraps `cloud_enum` (multi-cloud), `s3scanner` (S3 perms), `cloudfail`
   (CloudFlare origin via DNS history). Each is optional and skipped if absent.
3. Read `cloud.txt`. For every bucket/host/IP found, **confirm it is in the
   engagement scope** (scope.py deny-wins) BEFORE touching it. An exposed bucket
   or origin IP that is out of scope is reported to the program, not tested.

Collection only. Nothing here is auto-tested; the scope gate still governs every
request you make afterwards.
