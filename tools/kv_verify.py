#!/usr/bin/env python3
"""Validate the KestrelVault catalog against JSON Schema v2, NRT rules, quality gates and KQLAnalyzer."""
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

NRT_BANNED: list[tuple[str, str]] = [
    (r"\bsearch\s+\*", "NRT syntax violation: {pat}"),
    (r"\bunion\b", "NRT syntax violation: {pat}"),
    (r"\bjoin\b", "NRT syntax violation: {pat}"),
    (r"\bexternaldata\b", "NRT syntax violation: {pat}"),
    (r"_GetWatchlist\s*\(", "NRT syntax violation: _GetWatchlist"),
    (r"\bago\s*\(", "NRT syntax violation: ago() filter"),
    (r"\bevaluate\b", "NRT syntax violation: evaluate"),
]
STUB_MARKERS = (
    "signinlogs | where timegenerated > ago(1h) | project timegenerated, userprincipalname, ipaddress",
    "deviceprocessevents | project timestamp, devicename, accountname, filename, processcommandline",
)
WATCHLIST_RE = re.compile(r"_GetWatchlist\(\s*['\"]([A-Za-z0-9_]+)['\"]\s*\)")
DEFAULT_MIN_SCORE = 70


def load_local_data(root: Path) -> dict[str, Any]:
    wl_file = root / "lib" / "watchlists" / "watchlist_schemas.json"
    return json.loads(wl_file.read_text(encoding="utf-8")) if wl_file.exists() else {"watchlists": {}}


def quality_score(doc: dict[str, Any]) -> tuple[int, dict[str, int]]:
    """Return a deterministic 0-100 completeness score and its component points."""
    parts: dict[str, int] = {}
    description = str(doc.get("description") or "")
    parts["description_depth"] = 10 if len(description) >= 80 else (5 if len(description) >= 40 else 0)
    name = str(doc.get("name") or "")
    parts["name_specificity"] = 5 if len(name) >= 30 else 0
    tactics = doc.get("tactics") or []
    parts["tactic_mapping"] = (5 if len(tactics) >= 1 else 0) + (5 if len(tactics) >= 2 else 0)
    fields = 0
    for mapping in doc.get("entity_mappings") or []:
        if isinstance(mapping, dict):
            fields += len(mapping.get("field_mappings") or [])
    parts["entity_coverage"] = 10 if fields >= 2 else (5 if fields >= 1 else 0)
    tuning = doc.get("tuning") or {}
    parts["watchlist_tuning"] = 10 if tuning.get("watchlists") else 0
    guidance = str(tuning.get("exclusion_guidance") or "")
    parts["exclusion_guidance"] = 10 if len(guidance) >= 50 else (5 if len(guidance) >= 25 else 0)
    response = doc.get("response") or {}
    triage = response.get("triage_steps") or []
    containment = response.get("containment_steps") or []
    parts["triage_depth"] = (5 if len(triage) >= 1 else 0) + (5 if len(triage) >= 2 else 0)
    parts["containment_depth"] = (5 if len(containment) >= 1 else 0) + (5 if len(containment) >= 2 else 0)
    query = str(doc.get("query") or "")
    parts["query_depth"] = 10 if len(query) >= 150 else (5 if len(query) >= 80 else 0)
    time_bounded = doc.get("rule_kind") == "NRT" or bool(re.search(r"\b(?:ago|between)\s*\(", query, re.IGNORECASE))
    parts["time_bounded"] = 10 if time_bounded else 0
    parts["output_bounded"] = 5 if re.search(r"\|\s*(project|summarize|distinct|take|top|mv-expand)\b", query, re.IGNORECASE) else 0
    return min(100, sum(parts.values())), parts


def _schema_error_message(error: Any) -> str:
    location = "/".join(str(p) for p in error.absolute_path)
    return f"{error.message} at {location}" if location else error.message


def _analyze_query(analyzer_url: str, doc: dict[str, Any], local_data: dict[str, Any]) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    referenced_tables: list[str] = []
    try:
        resp = requests.post(
            analyzer_url.rstrip("/") + "/api/analyze",
            json={"query": doc["query"], "environment": doc["platform"], "local_data": local_data},
            timeout=15,
        )
    except requests.RequestException as exc:
        return [f"KQLAnalyzer request failed: {exc.__class__.__name__}: {exc}"], referenced_tables
    if resp.status_code != 200:
        return [f"KQLAnalyzer HTTP {resp.status_code}: {resp.text[:200]}"], referenced_tables
    try:
        analysis = resp.json()
    except ValueError:
        return ["KQLAnalyzer returned invalid JSON"], referenced_tables
    for item in analysis.get("parsing_errors", []) or []:
        if isinstance(item, dict):
            errors.append(str(item.get("message") or item.get("description") or item))
        else:
            errors.append(str(item))
    referenced_tables = list(analysis.get("referenced_tables", []) or [])
    out_cols = set((analysis.get("output_columns") or {}).keys())
    if out_cols:
        for mapping in doc.get("entity_mappings", []) or []:
            for field in mapping.get("field_mappings", []) or []:
                column = field.get("column_name")
                if column and column not in out_cols:
                    errors.append(f"Missing entity column: {column}")
    return errors, referenced_tables


def validate_repo(
    root: Path,
    analyzer_url: str | None,
    strict: bool,
    min_score: int = DEFAULT_MIN_SCORE,
    report: Path | None = None,
) -> int:
    schema_path = root / "schemas" / "usecase.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema)
    local_data = load_local_data(root)
    watchlist_schemas = set((local_data.get("watchlists") or {}).keys())
    seen_ids: set[str] = set()
    seen_guids: set[str] = set()
    total_errors = 0
    total_warnings = 0
    passed = 0
    failed = 0
    scores: list[int] = []
    report_rules: list[dict[str, Any]] = []
    usecase_files = sorted((root / "usecases").rglob("usecase.yaml"))
    if not usecase_files:
        print("[FAIL] no usecase.yaml files found under usecases/")
        total_errors += 1
    for yf in usecase_files:
        rule_errors: list[str] = []
        rule_warnings: list[str] = []
        doc: dict[str, Any] = {}
        try:
            loaded = yaml.safe_load(yf.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                doc = loaded
            else:
                rule_errors.append("Usecase YAML must contain a mapping")
        except yaml.YAMLError as exc:
            rule_errors.append(f"YAML parse error: {exc}")
        rid = doc.get("id") if isinstance(doc, dict) else None
        rid_label = rid or yf.parent.name
        if doc:
            rule_errors.extend(_schema_error_message(err) for err in validator.iter_errors(doc))
            rguid = doc.get("guid")
            if rid in seen_ids:
                rule_errors.append(f"Duplicate ID: {rid}")
            if rguid in seen_guids:
                rule_errors.append(f"Duplicate GUID: {rguid}")
            if rid:
                seen_ids.add(rid)
            if rguid:
                seen_guids.add(rguid)

            query = str(doc.get("query") or "")
            normalized_query = re.sub(r"\s+", " ", query.strip().lower())
            if any(marker in normalized_query for marker in STUB_MARKERS):
                rule_errors.append("Stub query detected: replace the scaffold placeholder with production detection logic")

            kind = doc.get("rule_kind")
            if kind == "Scheduled" and "schedule" not in doc:
                rule_errors.append("Schedule guard: Scheduled rules require a schedule block")
            if kind == "NRT" and "schedule" in doc:
                rule_errors.append("Schedule guard: NRT rules must not define a schedule block")
            if doc.get("platform") in ("sentinel", "m365_with_sentinel") and kind != "NRT" and "schedule" not in doc:
                rule_errors.append("Schedule guard: non-NRT rules compiled to Sentinel require a schedule block")

            declared_tables = [str(t) for t in (doc.get("tables") or [])]
            for table in declared_tables:
                if not re.search(rf"\b{re.escape(table)}\b", query):
                    rule_errors.append(f"Table consistency: declared table {table} does not appear in query")

            used_watchlists = sorted(set(WATCHLIST_RE.findall(query)))
            declared_watchlists = sorted(set(doc.get("tuning", {}).get("watchlists", []) or []))
            if used_watchlists != declared_watchlists:
                rule_errors.append(
                    f"Watchlist mismatch: query uses {used_watchlists} but tuning.watchlists declares {declared_watchlists}"
                )
            for wl in sorted(set(used_watchlists) | set(declared_watchlists)):
                if wl not in watchlist_schemas:
                    rule_errors.append(f"Undeclared watchlist schema: {wl}")

            if kind == "NRT":
                for pat, message in NRT_BANNED:
                    if re.search(pat, query, re.IGNORECASE):
                        rule_errors.append(message.format(pat=pat))
                # The style guide also forbids watchlists in NRT queries; _GetWatchlist is covered above.

            if analyzer_url and query and doc.get("platform"):
                analyzer_errors, referenced_tables = _analyze_query(analyzer_url, doc, local_data)
                rule_errors.extend(analyzer_errors)
                for table in referenced_tables or []:
                    if declared_tables and table not in declared_tables:
                        rule_errors.append(f"Undeclared referenced table: {table}")

        score, breakdown = quality_score(doc)
        scores.append(score)
        if score < min_score:
            rule_errors.append(f"Quality score {score} is below minimum {min_score}")

        state = "PASS" if not rule_errors else "FAIL"
        if state == "PASS":
            passed += 1
        else:
            failed += 1
        total_errors += len(rule_errors)
        total_warnings += len(rule_warnings)
        rel = yf.relative_to(root).as_posix()
        print(f"[{state}] {rid_label} ({rel}) quality={score}/100")
        for warning in rule_warnings:
            print(f"  - warning: {warning}")
        for err in rule_errors:
            print(f"  - {err}")
        report_rules.append(
            {
                "id": rid_label,
                "path": rel,
                "status": state,
                "quality": score,
                "quality_breakdown": breakdown,
                "errors": rule_errors,
                "warnings": rule_warnings,
                "platform": doc.get("platform"),
                "rule_kind": doc.get("rule_kind"),
                "tables": doc.get("tables", []),
                "watchlists": doc.get("tuning", {}).get("watchlists", []) if isinstance(doc.get("tuning"), dict) else [],
            }
        )

    average = round(sum(scores) / len(scores), 1) if scores else 0.0
    summary = {
        "total": len(usecase_files),
        "passed": passed,
        "failed": failed,
        "rules_with_errors": failed,
        "errors": total_errors,
        "warnings": total_warnings,
        "average_quality": average,
        "min_score": min_score,
        "analyzer_url_configured": bool(analyzer_url),
        "strict": strict,
    }
    print(
        f"Validation summary: {len(usecase_files)} rules | {passed} passed | {failed} failed | "
        f"{total_errors} errors | {total_warnings} warnings | average quality {average}/100"
    )
    if report is not None:
        report.parent.mkdir(parents=True, exist_ok=True)
        report.write_text(json.dumps({"summary": summary, "rules": report_rules}, indent=2), encoding="utf-8", newline="\n")
    return 1 if strict and total_errors > 0 else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate KestrelVault use cases.")
    parser.add_argument("--repo-root", default=".")
    parser.add_argument("--analyzer-url", default=os.getenv("KV_ANALYZER_URL"))
    parser.add_argument("--strict", action="store_true")
    parser.add_argument("--min-score", type=int, default=DEFAULT_MIN_SCORE)
    parser.add_argument("--report", default=None, help="Optional path for a JSON validation report.")
    args = parser.parse_args()
    analyzer_url = (args.analyzer_url or "").strip() or None
    report = Path(args.report) if args.report else None
    if report is not None and not report.is_absolute():
        report = Path(args.repo_root).resolve() / report
    return validate_repo(Path(args.repo_root).resolve(), analyzer_url, args.strict, args.min_score, report)


if __name__ == "__main__":
    sys.exit(main())
