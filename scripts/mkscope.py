#!/usr/bin/env python3
# scripts/mkscope.py
"""Write engagement.json from explicit scope values — verbatim, never widened.

Takes exactly the hosts/wildcards/CIDRs you pass and writes a scope file the
engine's deny-wins gate (scope.py) loads. It does NOT add wildcards or apexes on
its own: the scope is only ever what the program authorized. out_of_scope is
deny-wins. Stdlib only, no network.

Usage:
  python3 scripts/mkscope.py --name acme \\
      --in-scope "payments.target.com" \\
      --out-of-scope "" \\
      --seeds "https://payments.target.com/" \\
      [--out engagement.json]
"""

import argparse
import json
import os
import sys


def _split(s):
    """Split a comma/newline separated list into trimmed, non-empty items."""
    return [x.strip() for x in (s or "").replace("\n", ",").split(",") if x.strip()]


def main():
    ap = argparse.ArgumentParser(description="Create engagement.json from explicit scope values (verbatim).")
    ap.add_argument("--name", required=True, help="engagement name")
    ap.add_argument("--in-scope", required=True,
                    help="comma-separated hosts/wildcards/CIDRs, exactly as the program lists them")
    ap.add_argument("--out-of-scope", default="", help="comma-separated exclusions (deny-wins)")
    ap.add_argument("--seeds", required=True, help="comma-separated start URL(s)")
    ap.add_argument("--out", default="engagement.json", help="output path (default engagement.json)")
    args = ap.parse_args()

    scope = {
        "name": args.name.strip(),
        "in_scope": _split(args.in_scope),
        "out_of_scope": _split(args.out_of_scope),
        "seeds": _split(args.seeds),
    }
    if not scope["in_scope"]:
        sys.exit("mkscope: in_scope is empty — refusing to write an unscoped engagement")
    if not scope["seeds"]:
        sys.exit("mkscope: seeds is empty — need at least one start URL")

    # Optional: validate it loads through the real scope gate when available.
    try:
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "engine"))
        import scope as scope_mod  # noqa: E402
        scope_mod.Scope(scope["name"], scope["in_scope"], scope["out_of_scope"], scope["seeds"])
    except Exception:
        pass  # validation is best-effort; writing the file is the job

    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(scope, f, indent=2)
        f.write("\n")
    print("wrote %s" % args.out)
    print(json.dumps(scope, indent=2))


if __name__ == "__main__":
    main()
