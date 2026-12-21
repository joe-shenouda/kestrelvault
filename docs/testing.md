# Testing and Fixtures

KestrelVault ships 510 fixture files, each with a positive and a negative row, plus a Python unit/integration test suite.

## Fixture File Shape

```json
{
  "rule_id": "KV-IA-061",
  "table": "DeviceProcessEvents",
  "schema": "(Timestamp:datetime, DeviceName:string, AccountName:string, FileName:string, ProcessCommandLine:string, InitiatingProcessFileName:string)",
  "positive_rows": ["datetime(2026-01-01T10:00:00Z), \"wkst-01\", \"jdoe\", \"powershell.exe\", \"powershell.exe -nop\", \"chrome.exe\""],
  "negative_rows": ["datetime(2026-01-01T10:05:00Z), \"wkst-01\", \"jdoe\", \"notepad.exe\", \"notepad.exe readme.txt\", \"explorer.exe\""]
}
```

The fixture `schema` starts from the synthetic fixture library for the 11 core tables and appends any additional columns referenced by that rule's query, so the wrapped query type-checks completely against KQLAnalyzer.

## Commands

```bash
.venv/bin/python tools/kv_test_runner.py --analyzer-url "$KV_ANALYZER_URL"
```

Expected: `[PASS] <ID> fixture validated` for every rule and `Validated 510 fixtures | 0 errors`. The runner injects watchlist schemas from `lib/watchlists/watchlist_schemas.json` as `local_data`.

## Offline Unit Tests

```bash
pytest -q
```

Tests cover:
- Validator schema/quality/NRT/stub/table/schedule/watchlist behavior using temporary repositories and mocked analyzer responses
- Compiler output shape and counts (Sentinel ARM/YAML and Defender XDR)
- Scaffold, bulk materializer and manifest validator behavior
- Fixture presence and structure for all 510 rules
- Docs generation counts and MITRE layer metadata
- Defender Graph payload translation, dry run and create/update deployment against a fake HTTP opener
- Autofix failure classification buckets

CI does **not** rely on offline unit tests for KQL semantics: it starts the real KQLAnalyzer service, runs `kv_verify.py --strict`, validates all 510 fixtures, compiles both targets, rebuilds docs, and runs the repair queue before uploading reports.

## Autofix Repair Queue

```bash
.venv/bin/python tools/kv_autofix_dispatch.py --analyzer-url "$KV_ANALYZER_URL" --out build/repair_queue.json
```

Buckets: `stub_query`, `schema_error`, `nrt_violation`, `kql_parse_error`, `missing_entity_column`. Exit code is 1 while any bucket is non-empty, and 0 when the catalog is clean. The build output is written to `build/repair_queue.json` (git-ignored).
