#!/usr/bin/env python3
"""Pre-flight validator for manifest CSV files under manifests/."""
from __future__ import annotations

import csv
import re
import sys
from pathlib import Path

REQUIRED = ["id", "domain", "slug", "name", "platform", "kind"]
ID_RE = re.compile(r"^KV-[A-Z0-9]+-[0-9]{3}$")
SLUG_RE = re.compile(r"^[a-z0-9_]+$")
PLATFORMS = {"sentinel", "m365", "m365_with_sentinel"}
KINDS = {"Scheduled", "NRT", "CustomDetection"}


def main() -> int:
    files = sorted(Path("manifests").glob("*.csv"))
    if not files:
        print("ERROR: No CSV files found in manifests/", file=sys.stderr)
        return 1

    seen_ids: set[str] = set()
    seen_slugs: set[str] = set()
    errors = 0
    total = 0

    for f in files:
        with f.open("r", encoding="utf-8", newline="") as fh:
            reader = csv.DictReader(fh)
            if reader.fieldnames != REQUIRED:
                print(f"[FAIL] {f}: expected header {REQUIRED}, got {reader.fieldnames}")
                errors += 1
                continue
            for idx, row in enumerate(reader, start=2):
                total += 1
                rid = row["id"].strip()
                slug = row["slug"].strip()
                name = row["name"].strip()
                plat = row["platform"].strip()
                kind = row["kind"].strip()
                if not ID_RE.match(rid) or rid in seen_ids:
                    print(f"[FAIL] {f}:{idx} invalid or duplicate id '{rid}'")
                    errors += 1
                seen_ids.add(rid)
                key = f"{row['domain'].strip()}/{slug}"
                if not SLUG_RE.match(slug) or key in seen_slugs:
                    print(f"[FAIL] {f}:{idx} invalid or duplicate slug '{key}'")
                    errors += 1
                seen_slugs.add(key)
                if not (10 <= len(name) <= 120):
                    print(f"[FAIL] {f}:{idx} name length out of bounds (10-120): '{name}'")
                    errors += 1
                if plat not in PLATFORMS or kind not in KINDS:
                    print(f"[FAIL] {f}:{idx} invalid platform/kind: {plat}/{kind}")
                    errors += 1

    print(f"Checked {total} rows across {len(files)} files | {errors} errors")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
