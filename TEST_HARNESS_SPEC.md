# KestrelVault — Offline & Sandbox Test Harness

Every production rule ships with a paired positive (true-positive) and negative (benign) test fixture under `tests/fixtures/<id>.json`.

## 1. Fixture Schema (`tests/fixtures/KV-IA-061.json`)
```json
{
  "rule_id": "KV-IA-061",
  "table": "DeviceProcessEvents",
  "schema": "(Timestamp:datetime, DeviceName:string, AccountName:string, FileName:string, ProcessCommandLine:string, InitiatingProcessFileName:string)",
  "positive_rows": [
    "datetime(2026-01-01T10:00:00Z), \"wkst-01\", \"jdoe\", \"powershell.exe\", \"powershell.exe -nop\", \"chrome.exe\""
  ],
  "negative_rows": [
    "datetime(2026-01-01T10:05:00Z), \"wkst-01\", \"jdoe\", \"notepad.exe\", \"notepad.exe readme.txt\", \"explorer.exe\""
  ]
}
```

The core schemas for `SigninLogs`, `AuditLogs`, `OfficeActivity`, `AzureActivity`, `AzureDiagnostics`, `StorageBlobLogs`, `DeviceProcessEvents`, `DeviceFileEvents`, `IdentityLogonEvents`, `IdentityDirectoryEvents` and `UrlClickEvents` follow the synthetic fixture library. Columns additionally referenced by a rule's query are appended so the wrapped query type-checks completely.

## 2. Test Runner (`tools/kv_test_runner.py`)

```bash
.venv/bin/python tools/kv_test_runner.py --analyzer-url "$KV_ANALYZER_URL"
```

For each fixture, the runner wraps the rule query in KQL `datatable()` blocks for the declared table and validates both rows against KQLAnalyzer. Watchlist schemas from `lib/watchlists/watchlist_schemas.json` are supplied as `local_data`, so rules using `_GetWatchlist()` are validated with their real column shapes. The harness is non-destructive: it never ingests data into a workspace.

Expected output: `[PASS] <ID> fixture validated` per fixture and `Validated 510 fixtures | 0 errors`. The generated repository contains 510 fixtures and 1,020 rows.
