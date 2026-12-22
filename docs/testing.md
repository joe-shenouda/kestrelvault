# Testing and Fixtures

KestrelVault ships **510 paired test fixtures** under `tests/fixtures/` plus a Python unit/integration test suite:

- **492 / 492 single-table rules (96.5% of the catalog)** carry `"behavioral": true` fixtures (`86` `core`, `310` `standard`, `96` `tuning_required`), verified both by Dockerized `KQLAnalyzer` and by deterministic local KQL execution in `tools/kv_kql_eval.py`.
- **18 multi-table join rules** are syntax- and schema-validated against `KQLAnalyzer` using their paired positive/negative `datatable()` fixtures.

## Fixture File Shape

```json
{
  "rule_id": "KV-IA-061",
  "table": "DeviceProcessEvents",
  "behavioral": true,
  "schema": "(Timestamp:datetime, DeviceName:string, AccountName:string, FileName:string, ProcessCommandLine:string, InitiatingProcessFileName:string)",
  "positive_rows": ["datetime(2026-01-01T10:00:00Z), \"wkst-01\", \"jdoe\", \"powershell.exe\", \"powershell.exe -nop\", \"chrome.exe\""],
  "negative_rows": ["datetime(2026-01-01T10:05:00Z), \"wkst-01\", \"jdoe\", \"notepad.exe\", \"notepad.exe readme.txt\", \"explorer.exe\""]
}
```

The fixture `schema` declares every column referenced by the rule's query so the wrapped `datatable()` query type-checks cleanly against `KQLAnalyzer`. When `"behavioral": true` is set, `tools/kv_kql_eval.py` executes the full KQL pipeline (`let` bindings, `_GetWatchlist` CSV lookup against `lib/watchlists/csv/`, `where`, `extend`, `mv-expand`, `join`, `summarize`, `project`, `distinct`, `sort`, `top`, `take`, `between`, `ipv4_is_private`, `datetime_part`, `array_length`, `trim`, `matches regex`) and enforces:

1. `positive_rows` produces **at least one** matching alert row.
2. Every mapped entity column in `entity_mappings` is **non-empty** on the positive output.
3. `negative_rows` produces **zero** matching alert rows (including watchlist-excluded or below-threshold near misses).

## Commands

Run KQLAnalyzer schema/syntax validation + local behavioral evaluation together:

```bash
.venv/bin/python tools/kv_test_runner.py --analyzer-url "$KV_ANALYZER_URL" --eval-behavior --workers 8
```

Or run behavioral evaluation offline without Docker:

```bash
python3 tools/kv_test_runner.py --eval-behavior
```

Expected: `[PASS] <ID> fixture validated` for every rule and `Validated 510 fixtures | 492 behavioral | 0 errors`. When `--analyzer-url` is provided, the runner injects watchlist schemas from `lib/watchlists/watchlist_schemas.json` as `local_data`.

## Unit & Behavioral Test Suite

```bash
pytest -q
```

Tests cover:
- All **492** `"behavioral": true` repository fixtures (`tests/test_kql_eval.py::test_all_repo_behavioral_fixtures_pass`) plus unit tests for `kv_kql_eval.py` operators
- Full 510-rule offline catalog verification asserting **0 errors and 0 warnings** (`tests/test_verify.py::test_json_output_on_existing_catalog`)
- Validator schema/quality/NRT/stub/table/schedule/watchlist/hygiene behavior using temporary repositories and mocked analyzer responses
- Compiler output shape, `--tier` / `--disabled` filtering, Sentinel suppression/incident config, and Defender XDR `impactedAssets` + `mitreTechniques`
- Coverage report CLI (`tools/kv_coverage_report.py`), scaffold, bulk materializer, and manifest validator behavior
- Fixture presence and structure for all 510 rules
- Docs generation counts, deployment tiers, and MITRE Navigator v4.5 layer metadata
- Defender Graph payload translation, dry run, and create/update deployment against a fake HTTP opener
- Autofix failure classification buckets

CI runs both `pytest -q` (enforcing all 492 behavioral fixtures and 0 warnings) and the live Dockerized `KQLAnalyzer` service across all 510 rules and 510 fixtures, then compiles both targets, verifies zero documentation drift (`tools/build_docs.py --check`), and runs the repair queue.

## Autofix Repair Queue

```bash
.venv/bin/python tools/kv_autofix_dispatch.py --analyzer-url "$KV_ANALYZER_URL" --out build/repair_queue.json
```

Buckets: `stub_query`, `schema_error`, `nrt_violation`, `kql_parse_error`, `missing_entity_column`. Exit code is 1 while any bucket is non-empty, and 0 when the catalog is clean. The build output is written to `build/repair_queue.json` (git-ignored).
