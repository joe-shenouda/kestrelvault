# Interoperability

KestrelVault shares the use-case vocabulary, KQLAnalyzer protocol and tuning conventions used by FalconForge-style detection pipelines while remaining a standalone schema v2 catalog.

## KQLAnalyzer REST Contract

`kv_verify.py` and `kv_test_runner.py` call:

```http
POST <analyzer-url>/api/analyze
Content-Type: application/json

{
  "query": "<KQL>",
  "environment": "sentinel | m365 | m365_with_sentinel",
  "local_data": {
    "watchlists": {
      "kv_trusted_asns": {"AutonomousSystemNumber": "string", "Description": "string"}
    }
  }
}
```

The response contains `output_columns`, `parsing_errors`, `referenced_tables`, `referenced_columns`, referenced functions and elapsed time. The validator fails on any parsing error and on any entity-mapping column absent from `output_columns`. `m365_with_sentinel` is the merged environment KQLAnalyzer builds from the `m365` and `sentinel` schemas.

The local watchlist schema file uses KQLAnalyzer's flat map shape (alias -> column -> type). Each entry mirrors the CSV header of its deployable watchlist in `lib/watchlists/csv/`.

## FalconForge-Style Pipeline Mapping

| Concept | KestrelVault | FalconForge / shared pipeline concept |
| :--- | :--- | :--- |
| Rule ID | `KV-<BLOCK>-<NNN>` | Use-case identifier |
| Rule metadata | `usecase.yaml` schema v2 | Detection metadata and ATT&CK-style tactic tagging |
| Query | `query` string | Detection query submitted to KQLAnalyzer |
| Entities | `entity_mappings` (entity_type, identifier, column_name) | Entity mapping / alert enrichment fields |
| Tuning | `tuning.watchlists` + exclusion guidance | Watchlist-backed exclusions |
| Validation | `kv_verify.py` + KQLAnalyzer REST | Analyzer-backed use-case validation loop |
| Response | `response.triage_steps` / `containment_steps` | Analyst runbook and response plan |

KestrelVault does not claim byte-for-byte compatibility with FalconForge's legacy `usecase.yml` schema. Instead it publishes:

- `docs/catalog.json` - machine-readable manifest of every rule with IDs, connectors, tables, tactics, watchlists, paths and playbook links
- `deploy/compiled/sentinel_arm/` and `deploy/compiled/sentinel_yaml/` - deployment bundles
- `deploy/compiled/defender_xdr_json/` - canonical Defender payloads
- `schemas/usecase.schema.json` - the standalone schema v2 contract

## Fixture Wrapping Contract

`kv_test_runner.py` wraps each fixture's table as:

```kql
let DeviceProcessEvents = datatable(Timestamp:datetime, DeviceName:string, ...)[
  <positive or negative row>
];
<rule query>
```

and posts the combined query to KQLAnalyzer with the rule's environment and watchlist `local_data`. Other tables referenced by a join remain resolved from the analyzer environment schema.

## Defender Graph Security Interoperability

Compiler output follows the canonical KestrelVault payload shape (`displayName`, `isEnabled`, `queryCondition`, `schedule.period`, `detectionAction.alertTemplate`). Because Microsoft Graph beta now requires client-provided `id`, `status` and `schedule.frequency`, `tools/kv_deploy_defender.py` performs a deterministic adapter step:

- id derived from the `[KV-XX-NNN]` prefix in displayName (or explicit `id` if supplied)
- `isEnabled: true/false` -> `status: enabled/disabled`
- `period: "0"` -> `frequency: "PT0S"`; `period: "1H"` -> `frequency: "PT1H"`
- `@odata.type` set to `#microsoft.graph.security.detectionRule`

`normalize_payload()` is covered by unit tests, and `--dry-run` prints the translated rules without network access.

## Trademarks

KestrelVault is independent and unaffiliated with Microsoft or FalconForce. Product names and upstream project names are used descriptively only.
