# Architecture

KestrelVault keeps every detection as a single validated YAML source of truth and derives documentation, fixtures, deployment payloads and quality reports from it.

## Data Flow

```text
manifests/*.csv
    |
    v
usecases/<domain>/<id>_<slug>/usecase.yaml   (canonical source, schema v2)
    |--------------------------|--------------------------|
    v                          v                          v
tools/kv_verify.py       tools/kv_test_runner.py    tools/build_docs.py
(schema, NRT, tables,    (positive + negative       (CATALOG.md, 510 playbooks,
 watchlists, quality,     datatable() fixtures       MITRE layer, catalog.json)
 KQLAnalyzer REST API)    against KQLAnalyzer)             |
    |                                                     v
    |                 tools/compile_sentinel.py      docs/*
    |                 tools/compile_defender_xdr.py
    |                          |
    v                          v
deploy/reports/        deploy/compiled/ (git-ignored artifacts)
validation.json        sentinel_arm/, sentinel_yaml/, defender_xdr_json/
```

## Layers

| Layer | Implementation |
| :--- | :--- |
| Target platforms | Microsoft Sentinel, Microsoft Defender XDR, unified XDR (`m365_with_sentinel`) |
| Core tactics | Initial Access, Credential Access, Persistence, Defense Evasion, Lateral Movement, Exfiltration & Impact |
| Catalog contract | JSON Schema v2 (`schemas/usecase.schema.json`) |
| Validation gate | `kv_verify.py` (schema, stubs, tables, NRT, schedules, watchlists, quality) + KQLAnalyzer REST API |
| Test gate | `kv_test_runner.py` with one positive and one negative fixture per rule |
| Compilation | `compile_sentinel.py` (ARM JSON + YAML mirror) and `compile_defender_xdr.py` (Graph Security payloads) |
| Deployment | Bicep modules, Azure OIDC workflow, Defender Graph helper, Logic Apps, workbook, watchlist CSVs |
| Documentation | `build_docs.py` generates the catalog, per-rule playbooks, MITRE layer, catalog manifest and index |

## Schema v2

Each `usecase.yaml` declares:

- Identity and metadata: `id`, deterministic `guid`, `name`, `version`, `status`, `description`
- Targeting: `platform` (`sentinel`, `m365`, `m365_with_sentinel`), `rule_kind` (`Scheduled`, `NRT`, `CustomDetection`), `severity`, `tactics`
- Telemetry contract: `required_data_connectors`, `tables`
- Logic: `schedule` (Scheduled only), `query`, `entity_mappings`
- Operations: `tuning.watchlists`, `tuning.exclusion_guidance`, `response.triage_steps`, `response.containment_steps`
- Optional `techniques` (MITRE ATT&CK technique/sub-technique IDs) and `custom_details`

GUIDs are deterministic per ID block: IA `11111111-...`, CA `22222222-...`, PE `33333333-...`, DE `44444444-...`, LM `55555555-...`, EX `66666666-...`.

## Validation Gates

1. **YAML and JSON Schema v2** - required fields, enums, patterns, nested shapes, tactic scope.
2. **Uniqueness** - duplicate IDs and GUIDs are rejected case-sensitively.
3. **Stub detection** - scaffold queries from `kv_bulk_materialize.py` are rejected.
4. **Schedule guard** - Scheduled rules require a schedule; NRT rules forbid one; non-NRT Sentinel rules require one for compilation.
5. **Table consistency** - each declared table appears in the query; KQLAnalyzer-referenced tables must be declared.
6. **Watchlist alignment** - `tuning.watchlists` exactly matches `_GetWatchlist()` calls and every alias has a local schema.
7. **NRT safety** - NRT rules reject `join`, `union`, `search *`, `externaldata`, `_GetWatchlist`, `ago()`, and `evaluate`.
8. **KQLAnalyzer semantics** - `POST /api/analyze` with the environment and watchlist `local_data`; parsing errors fail and every entity-mapping column must exist in `output_columns`.
9. **Quality score** - deterministic 0-100; strict mode fails below `--min-score` (default 70).
10. **Fixture harness** - positive and negative rows are wrapped in `datatable()` blocks and validated for each rule.

## Quality Score (100 points)

| Component | Points |
| :--- | :---: |
| Description depth (>=80 chars; partial >=40) | 10 |
| Name specificity (>=30 chars) | 5 |
| Tactic mapping (>=1 tactic + bonus for >=2) | 10 |
| Entity coverage (>=2 mapped fields; partial for 1) | 10 |
| Watchlist-backed tuning (>=1 watchlist) | 10 |
| Exclusion guidance (>=50 chars; partial >=25) | 10 |
| Triage depth (>=1 step + bonus for >=2) | 10 |
| Containment depth (>=1 step + bonus for >=2) | 10 |
| Query depth (>=150 chars; partial >=80) | 10 |
| Time bounded (`ago()`/`between()` or NRT engine window) | 10 |
| Explicit output reduction (`project`/`summarize`/etc.) | 5 |

At release the catalog averages **85.1/100** with a minimum gate of 70 (single-step reference rules sit at the lower bound; custom rules include two triage and two containment steps).

## Compilers

- **Sentinel:** every `sentinel` and `m365_with_sentinel` rule becomes an ARM resource of type `Microsoft.OperationalInsights/workspaces/providers/alertRules` (apiVersion `2023-11-01`), kind `NRT` or `Scheduled`, forwarding optional `techniques`/`subTechniques` and `customDetails`. Enabled is true only for `status: production`. A YAML mirror is generated for portable review.
- **Defender XDR:** every `m365` and `m365_with_sentinel` rule becomes `deploy/compiled/defender_xdr_json/<id>.json` with `displayName`, `isEnabled`, `queryCondition.queryText`, `schedule.period` (`0` for NRT, or mapped from `schedule.query_frequency` to `1H`/`3H`/`12H`/`24H`), and `detectionAction.alertTemplate` (including optional `mitreTechniques`). `kv_deploy_defender.py` translates this canonical shape to the current Graph beta contract at deploy time.

## Design Decisions

- **Pinned upstream analyzer:** `vendor/KQLAnalyzer` is a git submodule pinned at commit `e78c74e`. The local Compose service builds that commit; an anonymous pull of `ghcr.io/falconforceteam/kqlanalyzer:latest` returned HTTP 403 during verification, so CI does not depend on it.
- **Watchlist `local_data` shape:** KQLAnalyzer expects `{"watchlists": {"alias": {"Column": "type"}}}`. The local schema file uses this flat shape; the CSV headers and Bicep templates match the same columns.
- **Graph API drift:** Microsoft's Graph beta custom-detection contract now requires client-supplied `id`, `status`, `schedule.frequency`, and no longer accepts `isEnabled` after its deprecation date. Compiler output stays canonical to the build book; the deployment helper performs the translation and upsert.
- **Generated vs committed:** `docs/` is committed and CI fails on drift. `deploy/compiled/`, `deploy/reports/` and `build/` are generated artifacts and git-ignored.
- **Standalone schema:** the KestrelVault contract is intentionally standalone (schema v2) while preserving the shared concepts, KQLAnalyzer protocol and entity/tuning conventions used by FalconForge-style pipelines; see [interoperability.md](interoperability.md).
