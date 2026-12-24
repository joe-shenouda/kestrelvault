#!/usr/bin/env python3
"""Validate positive/negative fixture queries against KQLAnalyzer and optional behavioral KQL execution."""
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

try:
    from tools.kv_kql_eval import load_watchlist_csvs, verify_fixture_behavior
except ImportError:  # pragma: no cover - direct script execution from tools/
    from kv_kql_eval import load_watchlist_csvs, verify_fixture_behavior

_DEFAULT_REQUESTS_POST = requests.post
TABLE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def build_wrapped_query(table: str, schema: str, rows: list[str], rule_query: str) -> str:
    row_block = ",\n  ".join(rows)
    return f"let {table} = datatable{schema}[\n  {row_block}\n];\n{rule_query}"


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


def _analyze_fixture(
    analyzer_url: str,
    rid: str,
    table: str,
    schema: str,
    data: dict[str, Any],
    rule: dict[str, Any],
    local_data: dict[str, Any],
    session: requests.Session | None = None,
) -> list[str]:
    fail_lines: list[str] = []
    post_fn = session.post if (session is not None and requests.post is _DEFAULT_REQUESTS_POST) else requests.post
    for label in ("positive_rows", "negative_rows"):
        wrapped = build_wrapped_query(table, schema, data[label], rule["query"])
        try:
            resp = post_fn(
                analyzer_url.rstrip("/") + "/api/analyze",
                json={"query": wrapped, "environment": rule["platform"], "local_data": local_data},
                timeout=30,
            )
        except requests.RequestException as exc:
            fail_lines.append(f"[FAIL] {rid} ({label}): analyzer request failed: {exc}")
            continue
        if resp.status_code != 200:
            fail_lines.append(f"[FAIL] {rid} ({label}): analyzer HTTP {resp.status_code}: {resp.text[:160]}")
            continue
        analysis = resp.json()
        parse_errs = analysis.get("parsing_errors", [])
        if parse_errs:
            details = [str(item.get("message") if isinstance(item, dict) else item) for item in parse_errs]
            fail_lines.append(f"[FAIL] {rid} ({label}): {details}")
    return fail_lines


VALID_TACTICS: tuple[str, ...] = (
    "initial_access",
    "credential_access",
    "persistence",
    "defense_evasion",
    "lateral_movement",
    "exfiltration_impact",
)


def run_fixtures(
    root: Path,
    analyzer_url: str | None,
    workers: int = 1,
    eval_behavior: bool = False,
    tactic: str | None = None,
) -> int:
    if workers < 1:
        raise ValueError("workers must be >= 1")
    if tactic is not None and tactic not in VALID_TACTICS:
        raise ValueError(f"Unknown tactic {tactic!r}; valid tactics: {', '.join(VALID_TACTICS)}")
    local_data = load_local_data(root)
    watchlists = load_watchlist_csvs(root) if eval_behavior else {}

    search_base = (root / "usecases" / tactic) if tactic else (root / "usecases")
    rules: dict[str, dict[str, Any]] = {}
    if search_base.exists():
        for yf in sorted(search_base.rglob("usecase.yaml")):
            doc = yaml.safe_load(yf.read_text(encoding="utf-8"))
            if isinstance(doc, dict) and "id" in doc:
                rules[doc["id"]] = doc

    fixtures_dir = root / "tests" / "fixtures"
    fixtures = sorted(fixtures_dir.glob("*.json")) if fixtures_dir.exists() else []
    if not fixtures:
        print("[FAIL] No fixtures found under tests/fixtures/", file=sys.stderr)
        return 1

    staged: list[dict[str, Any]] = []
    behavioral_checked = 0
    matched_fixtures = 0
    for fx in fixtures:
        fail_lines: list[str] = []
        try:
            data = json.loads(fx.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            staged.append({"rid": None, "fail_lines": [f"[FAIL] Fixture {fx.name}: cannot read JSON ({exc})"], "analyze": None})
            continue
        rid = data.get("rule_id")
        if rid not in rules:
            if tactic is not None:
                continue
            staged.append({"rid": rid, "fail_lines": [f"[FAIL] Fixture {fx.name} references unknown rule {rid}"], "analyze": None})
            continue
        matched_fixtures += 1
        rule = rules[rid]
        table = str(data.get("table") or "")
        schema = str(data.get("schema") or "")
        if not TABLE_RE.match(table) or not schema.startswith("(") or not schema.endswith(")"):
            staged.append({"rid": rid, "fail_lines": [f"[FAIL] Fixture {fx.name}: invalid table or schema"], "analyze": None})
            continue
        rows_ok = True
        for label in ("positive_rows", "negative_rows"):
            rows = data.get(label)
            if not isinstance(rows, list) or not rows:
                fail_lines.append(f"[FAIL] {rid} ({label}): fixture must include at least one row")
                rows_ok = False
        if not rows_ok:
            staged.append({"rid": rid, "fail_lines": fail_lines, "analyze": None})
            continue
        if eval_behavior and data.get("behavioral") is True:
            behavioral_checked += 1
            for berr in verify_fixture_behavior(rule, data, watchlists):
                fail_lines.append(f"[FAIL] {berr}")
        staged.append(
            {
                "rid": rid,
                "fail_lines": fail_lines,
                "analyze": (rid, table, schema, data, rule) if analyzer_url else None,
            }
        )

    if analyzer_url:
        to_analyze = [idx for idx, item in enumerate(staged) if item["analyze"] is not None]
        if to_analyze:
            session = _make_session(workers)
            try:
                if workers == 1 or len(to_analyze) == 1:
                    results_by_idx = {
                        idx: _analyze_fixture(analyzer_url, *staged[idx]["analyze"], local_data, session=session)
                        for idx in to_analyze
                    }
                else:
                    results_by_idx = {}
                    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
                        future_map = {
                            executor.submit(
                                _analyze_fixture, analyzer_url, *staged[idx]["analyze"], local_data, session
                            ): idx
                            for idx in to_analyze
                        }
                        for future in concurrent.futures.as_completed(future_map):
                            idx = future_map[future]
                            results_by_idx[idx] = future.result()
            finally:
                session.close()
            for idx in to_analyze:
                staged[idx]["fail_lines"].extend(results_by_idx[idx])

    errors = 0
    for item in staged:
        for line in item["fail_lines"]:
            print(line)
            errors += 1
        if item["rid"] and not item["fail_lines"]:
            print(f"[PASS] {item['rid']} fixture validated")

    total_count = matched_fixtures if tactic is not None else len(fixtures)
    suffix = f" | {behavioral_checked} behavioral" if eval_behavior else ""
    print(f"Validated {total_count} fixtures{suffix} | {errors} errors")
    return 1 if errors else 0


def main() -> int:
    p = argparse.ArgumentParser(description="Validate KestrelVault rule fixtures.")
    p.add_argument("--analyzer-url", default=os.getenv("KV_ANALYZER_URL"))
    p.add_argument("--repo-root", default=".")
    p.add_argument("--workers", type=int, default=1, help="Number of concurrent KQLAnalyzer HTTP workers (default: 1).")
    p.add_argument("--tactic", default=None, help=f"Limit fixture run to one tactic folder ({', '.join(VALID_TACTICS)}).")
    p.add_argument(
        "--eval-behavior",
        action="store_true",
        help="Execute KQL logic locally on fixtures marked behavioral=true to assert positive match and negative non-match.",
    )
    a = p.parse_args()
    if a.workers < 1:
        p.error("--workers must be >= 1")
    if a.tactic is not None and a.tactic not in VALID_TACTICS:
        p.error(f"Unknown tactic {a.tactic!r}; valid tactics: {', '.join(VALID_TACTICS)}")
    root = Path(a.repo_root).resolve()
    analyzer_url = (a.analyzer_url or "").strip() or None
    return run_fixtures(root, analyzer_url, workers=a.workers, eval_behavior=a.eval_behavior, tactic=a.tactic)


if __name__ == "__main__":
    sys.exit(main())
