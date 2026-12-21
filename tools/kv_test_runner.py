#!/usr/bin/env python3
"""Validate positive/negative fixture queries against a KQLAnalyzer REST service."""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

import requests
import yaml

TABLE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def build_wrapped_query(table: str, schema: str, rows: list[str], rule_query: str) -> str:
    row_block = ",\n  ".join(rows)
    return f"let {table} = datatable{schema}[\n  {row_block}\n];\n{rule_query}"


def load_local_data(root: Path) -> dict[str, Any]:
    wl_file = root / "lib" / "watchlists" / "watchlist_schemas.json"
    return json.loads(wl_file.read_text(encoding="utf-8")) if wl_file.exists() else {"watchlists": {}}


def main() -> int:
    p = argparse.ArgumentParser(description="Validate KestrelVault rule fixtures.")
    p.add_argument("--analyzer-url", default=os.getenv("KV_ANALYZER_URL"))
    p.add_argument("--repo-root", default=".")
    a = p.parse_args()
    root = Path(a.repo_root).resolve()
    analyzer_url = (a.analyzer_url or "").strip() or None
    local_data = load_local_data(root)

    rules: dict[str, dict[str, Any]] = {}
    for yf in sorted((root / "usecases").rglob("usecase.yaml")):
        doc = yaml.safe_load(yf.read_text(encoding="utf-8"))
        if isinstance(doc, dict) and "id" in doc:
            rules[doc["id"]] = doc

    fixtures_dir = root / "tests" / "fixtures"
    fixtures = sorted(fixtures_dir.glob("*.json")) if fixtures_dir.exists() else []
    if not fixtures:
        print("[FAIL] No fixtures found under tests/fixtures/", file=sys.stderr)
        return 1

    errors = 0
    for fx in fixtures:
        try:
            data = json.loads(fx.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"[FAIL] Fixture {fx.name}: cannot read JSON ({exc})")
            errors += 1
            continue
        rid = data.get("rule_id")
        if rid not in rules:
            print(f"[FAIL] Fixture {fx.name} references unknown rule {rid}")
            errors += 1
            continue
        rule = rules[rid]
        table = str(data.get("table") or "")
        schema = str(data.get("schema") or "")
        if not TABLE_RE.match(table) or not schema.startswith("(") or not schema.endswith(")"):
            print(f"[FAIL] Fixture {fx.name}: invalid table or schema")
            errors += 1
            continue
        rows_ok = True
        for label in ("positive_rows", "negative_rows"):
            rows = data.get(label)
            if not isinstance(rows, list) or not rows:
                print(f"[FAIL] {rid} ({label}): fixture must include at least one row")
                errors += 1
                rows_ok = False
        if not rows_ok:
            continue
        if analyzer_url:
            for label in ("positive_rows", "negative_rows"):
                wrapped = build_wrapped_query(table, schema, data[label], rule["query"])
                try:
                    resp = requests.post(
                        analyzer_url.rstrip("/") + "/api/analyze",
                        json={"query": wrapped, "environment": rule["platform"], "local_data": local_data},
                        timeout=30,
                    )
                except requests.RequestException as exc:
                    print(f"[FAIL] {rid} ({label}): analyzer request failed: {exc}")
                    errors += 1
                    continue
                if resp.status_code != 200:
                    print(f"[FAIL] {rid} ({label}): analyzer HTTP {resp.status_code}: {resp.text[:160]}")
                    errors += 1
                    continue
                analysis = resp.json()
                parse_errs = analysis.get("parsing_errors", [])
                if parse_errs:
                    details = []
                    for item in parse_errs:
                        details.append(str(item.get("message") if isinstance(item, dict) else item))
                    print(f"[FAIL] {rid} ({label}): {details}")
                    errors += 1
        print(f"[PASS] {rid} fixture validated")
    print(f"Validated {len(fixtures)} fixtures | {errors} errors")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
