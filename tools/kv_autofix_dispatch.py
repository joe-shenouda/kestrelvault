#!/usr/bin/env python3
"""Classify failing KestrelVault rules into a structured repair queue."""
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
from jsonschema import Draft202012Validator

NRT_BANNED = [r"\bsearch\s+\*", r"\bunion\b", r"\bjoin\b", r"\bexternaldata\b", r"\b_GetWatchlist\b"]
STUB_MARKERS = [
    "SigninLogs | where TimeGenerated > ago(1h) | project TimeGenerated, UserPrincipalName, IPAddress",
    "DeviceProcessEvents | project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine",
]


def load_local_data(root: Path) -> dict[str, Any]:
    wl_file = root / "lib" / "watchlists" / "watchlist_schemas.json"
    return json.loads(wl_file.read_text(encoding="utf-8")) if wl_file.exists() else {"watchlists": {}}


def classify_rule(yf: Path, validator: Draft202012Validator, local_data: dict[str, Any], analyzer_url: str | None) -> list[dict[str, Any]]:
    issues: list[dict[str, Any]] = []
    doc = yaml.safe_load(yf.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        return [{"id": yf.parent.name, "file": str(yf), "bucket": "schema_error", "detail": "usecase.yaml is not a mapping"}]
    rid = doc.get("id", yf.parent.name)
    query = (doc.get("query") or "").strip()
    normalized = re.sub(r"\s+", " ", query)

    for stub in STUB_MARKERS:
        if stub.lower() in normalized.lower():
            issues.append({"bucket": "stub_query", "detail": "Query is still a scaffold placeholder."})

    for err in validator.iter_errors(doc):
        issues.append({"bucket": "schema_error", "detail": err.message})

    if doc.get("rule_kind") == "NRT":
        for pat in NRT_BANNED:
            if re.search(pat, query, re.IGNORECASE):
                issues.append({"bucket": "nrt_violation", "detail": f"Banned NRT operator matched: {pat}"})

    if analyzer_url and query:
        try:
            resp = requests.post(
                analyzer_url.rstrip("/") + "/api/analyze",
                json={"query": query, "environment": doc.get("platform", "sentinel"), "local_data": local_data},
                timeout=15,
            )
            resp.raise_for_status()
            analysis = resp.json()
            for pe in analysis.get("parsing_errors", []):
                detail = pe.get("message") if isinstance(pe, dict) else str(pe)
                issues.append({"bucket": "kql_parse_error", "detail": str(detail)})
            out_cols = set((analysis.get("output_columns") or {}).keys())
            for em in doc.get("entity_mappings", []) or []:
                for fm in em.get("field_mappings", []) or []:
                    col = fm.get("column_name")
                    if out_cols and col not in out_cols:
                        issues.append({"bucket": "missing_entity_column", "detail": f"Column '{col}' missing from output_columns."})
        except requests.RequestException as exc:
            issues.append({"bucket": "kql_parse_error", "detail": f"KQLAnalyzer request failed: {exc}"})

    return [{"id": rid, "file": str(yf), **item} for item in issues]


def main() -> int:
    p = argparse.ArgumentParser(description="Generate structured agent repair queues.")
    p.add_argument("--repo-root", default=".")
    p.add_argument("--analyzer-url", default=os.getenv("KV_ANALYZER_URL"))
    p.add_argument("--out", default="build/repair_queue.json")
    a = p.parse_args()

    root = Path(a.repo_root).resolve()
    schema = json.loads((root / "schemas" / "usecase.schema.json").read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema)
    local_data = load_local_data(root)
    analyzer_url = (a.analyzer_url or "").strip() or None

    queue: dict[str, list[dict[str, Any]]] = {
        "stub_query": [],
        "schema_error": [],
        "nrt_violation": [],
        "kql_parse_error": [],
        "missing_entity_column": [],
    }

    total_rules = 0
    for yf in sorted((root / "usecases").rglob("usecase.yaml")):
        total_rules += 1
        for issue in classify_rule(yf, validator, local_data, analyzer_url):
            queue[issue["bucket"]].append(issue)

    out_path = root / a.out
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(queue, indent=2), encoding="utf-8", newline="\n")

    total_issues = sum(len(v) for v in queue.values())
    print(f"Scanned {total_rules} rules | {total_issues} total issues written to {out_path}")
    for bucket, items in queue.items():
        print(f"  - {bucket}: {len(items)}")
    return 1 if total_issues > 0 else 0


if __name__ == "__main__":
    sys.exit(main())
