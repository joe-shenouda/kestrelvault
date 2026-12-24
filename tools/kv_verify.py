#!/usr/bin/env python3
"""Validate the KestrelVault catalog against JSON Schema v2, NRT rules, quality gates and KQLAnalyzer."""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

import requests
from requests.adapters import HTTPAdapter
import yaml
from jsonschema import Draft202012Validator

_DEFAULT_REQUESTS_POST = requests.post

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


def _make_session(workers: int) -> requests.Session:
    session = requests.Session()
    pool_size = max(1, workers)
    adapter = HTTPAdapter(pool_connections=pool_size, pool_maxsize=pool_size)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session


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


def _analyze_query(
    analyzer_url: str,
    doc: dict[str, Any],
    local_data: dict[str, Any],
    session: requests.Session | None = None,
) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    referenced_tables: list[str] = []
    post_fn = session.post if (session is not None and requests.post is _DEFAULT_REQUESTS_POST) else requests.post
    try:
        resp = post_fn(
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


VALID_TACTICS: tuple[str, ...] = (
    "initial_access",
    "credential_access",
    "persistence",
    "defense_evasion",
    "lateral_movement",
    "exfiltration_impact",
)


def validate_repo(
    root: Path,
    analyzer_url: str | None,
    strict: bool,
    min_score: int = DEFAULT_MIN_SCORE,
    report: Path | None = None,
    json_output: bool = False,
    workers: int = 1,
    tactic: str | None = None,
) -> int:
    if workers < 1:
        raise ValueError("workers must be >= 1")
    if tactic is not None and tactic not in VALID_TACTICS:
        raise ValueError(f"Unknown tactic {tactic!r}; valid tactics: {', '.join(VALID_TACTICS)}")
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
    search_base = (root / "usecases" / tactic) if tactic else (root / "usecases")
    usecase_files = sorted(search_base.rglob("usecase.yaml")) if search_base.exists() else []
    if not usecase_files:
        if not json_output:
            rel = f"usecases/{tactic}/" if tactic else "usecases/"
            print(f"[FAIL] no usecase.yaml files found under {rel}")
        total_errors += 1

    # Pass 1: deterministic local static validation in sorted file order.
    staged: list[dict[str, Any]] = []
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
        declared_tables: list[str] = []
        needs_analyzer = False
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

            for mapping in doc.get("entity_mappings") or []:
                if isinstance(mapping, dict) and mapping.get("entity_type") == "Account":
                    for field in mapping.get("field_mappings") or []:
                        if (
                            isinstance(field, dict)
                            and field.get("column_name") == "AccountName"
                            and field.get("identifier") == "FullName"
                        ):
                            rule_warnings.append(
                                "Entity hygiene: AccountName mapped to FullName; prefer identifier 'Name' for bare account names"
                            )
            if re.search(r"\b(?:Timestamp|TimeGenerated)\s*=\s*now\s*\(\s*\)", query, re.IGNORECASE):
                rule_warnings.append(
                    "Timestamp hygiene: avoid projecting now() as Timestamp/TimeGenerated; prefer max(Timestamp) or max(TimeGenerated)"
                )

            if analyzer_url and query and doc.get("platform"):
                needs_analyzer = True

        staged.append(
            {
                "yf": yf,
                "doc": doc,
                "rid_label": rid_label,
                "rule_errors": rule_errors,
                "rule_warnings": rule_warnings,
                "declared_tables": declared_tables,
                "needs_analyzer": needs_analyzer,
            }
        )

    # Pass 2: KQLAnalyzer HTTP calls with pooled session and optional worker concurrency.
    if analyzer_url:
        to_analyze = [idx for idx, item in enumerate(staged) if item["needs_analyzer"]]
        if to_analyze:
            session = _make_session(workers)
            try:
                if workers == 1 or len(to_analyze) == 1:
                    results_by_idx = {
                        idx: _analyze_query(analyzer_url, staged[idx]["doc"], local_data, session=session)
                        for idx in to_analyze
                    }
                else:
                    results_by_idx = {}
                    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
                        future_map = {
                            executor.submit(
                                _analyze_query, analyzer_url, staged[idx]["doc"], local_data, session
                            ): idx
                            for idx in to_analyze
                        }
                        for future in concurrent.futures.as_completed(future_map):
                            idx = future_map[future]
                            results_by_idx[idx] = future.result()
            finally:
                session.close()

            for idx in to_analyze:
                analyzer_errors, referenced_tables = results_by_idx[idx]
                item = staged[idx]
                item["rule_errors"].extend(analyzer_errors)
                declared_tables = item["declared_tables"]
                for table in referenced_tables or []:
                    if declared_tables and table not in declared_tables:
                        item["rule_errors"].append(f"Undeclared referenced table: {table}")

    # Pass 3: deterministic scoring, reporting, and output in sorted file order.
    for item in staged:
        yf = item["yf"]
        doc = item["doc"]
        rid_label = item["rid_label"]
        rule_errors = item["rule_errors"]
        rule_warnings = item["rule_warnings"]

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
        if not json_output:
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
                "deployment_tier": doc.get("deployment_tier", "standard"),
                "tables": doc.get("tables", []),
                "techniques": doc.get("techniques", []),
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
    if json_output:
        stdout_payload = {
            "total": len(usecase_files),
            "passed": passed,
            "failed": failed,
            "errors": total_errors,
            "warnings": total_warnings,
            "average_quality": average,
            "rules": [
                {
                    "id": r["id"],
                    "path": r["path"],
                    "status": r["status"],
                    "quality": r["quality"],
                    "errors": r["errors"],
                }
                for r in report_rules
            ],
        }
        print(json.dumps(stdout_payload, indent=2))
    else:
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
    parser.add_argument("--json", action="store_true", dest="json_output", help="Emit a single JSON object to stdout.")
    parser.add_argument("--workers", type=int, default=1, help="Number of concurrent KQLAnalyzer HTTP workers (default: 1).")
    parser.add_argument("--tactic", default=None, help=f"Limit validation to one tactic folder ({', '.join(VALID_TACTICS)}).")
    args = parser.parse_args()
    if args.workers < 1:
        parser.error("--workers must be >= 1")
    if args.tactic is not None and args.tactic not in VALID_TACTICS:
        parser.error(f"Unknown tactic {args.tactic!r}; valid tactics: {', '.join(VALID_TACTICS)}")
    analyzer_url = (args.analyzer_url or "").strip() or None
    report = Path(args.report) if args.report else None
    if report is not None and not report.is_absolute():
        report = Path(args.repo_root).resolve() / report
    return validate_repo(
        Path(args.repo_root).resolve(),
        analyzer_url,
        args.strict,
        args.min_score,
        report,
        json_output=args.json_output,
        workers=args.workers,
        tactic=args.tactic,
    )


if __name__ == "__main__":
    sys.exit(main())
