# Rule Authoring Guide

Read `AGENTS.md` and `KQL_SCHEMA_AND_STYLE_GUIDE.md` before adding or changing a rule.

## Workflow

1. Find the rule in `manifests/<domain>.csv` (six manifests: initial access, credential access, persistence, defense evasion, lateral movement, exfiltration impact).
2. Create or locate `usecases/<domain>/<id>_<slug>/usecase.yaml`. For a new rule:

   ```bash
   .venv/bin/python tools/kv_scaffold.py --id KV-XX-001 --domain <domain> --slug my_rule_slug --name "My Rule Name" --platform sentinel --kind Scheduled
   ```

   Bulk scaffolding uses the CSV manifests:

   ```bash
   .venv/bin/python tools/kv_bulk_materialize.py manifests/initial_access.csv --skip-existing
   ```

   **Never commit the scaffold placeholder query.** Replace it with complete detection logic matching the manifest title and description.
3. Replace `description`, `query`, `entity_mappings`, `tuning`, `response`, `required_data_connectors` and `tables` with production content.
4. Add a paired fixture at `tests/fixtures/<ID>.json` with `rule_id`, `table`, `schema`, `positive_rows` and `negative_rows`. See [testing.md](testing.md).
5. Run the gates:

   ```bash
   make manifests
   make verify
   .venv/bin/python tools/kv_test_runner.py --analyzer-url "$KV_ANALYZER_URL"
   make compile
   make docs
   .venv/bin/python tools/kv_autofix_dispatch.py --analyzer-url "$KV_ANALYZER_URL"
   ```

6. Commit in domain-scoped batches (for example `feat(defense_evasion): implement KV-DE-011..020`).

## Schema v2 Fields

| Field | Notes |
| :--- | :--- |
| `id` | `^KV-[A-Z0-9]+-[0-9]{3}$`; unique |
| `guid` | 36-character UUID; unique; deterministic per ID block |
| `name` | 10-120 characters |
| `version` | `major.minor.patch` |
| `status` | `production`, `experimental`, or `deprecated` (only production is enabled by compilers) |
| `description` | At least 30 characters; aim for 80+ for full quality points |
| `platform` | `sentinel`, `m365`, or `m365_with_sentinel` |
| `rule_kind` | `Scheduled`, `NRT`, or `CustomDetection` |
| `severity` | `Informational`, `Low`, `Medium`, or `High` |
| `tactics` | 1-3 of the six catalog tactics |
| `techniques` | Optional array of unique MITRE ATT&CK IDs (`T1234` or `T1234.001`) compiled to Sentinel, Defender XDR and the Navigator layer |
| `required_data_connectors` | Non-empty array of connector names required by `tables` |
| `tables` | Non-empty array; every declared table must appear in the query |
| `schedule` | Required for Scheduled; forbidden for NRT; `query_frequency`, `query_period`, `trigger_operator`, `trigger_threshold` |
| `query` | At least 20 characters; validated by KQLAnalyzer |
| `entity_mappings` | Non-empty; every `column_name` must be in final `output_columns` |
| `tuning.watchlists` | Must exactly match `_GetWatchlist()` aliases used in the query |
| `tuning.exclusion_guidance` | Actionable tuning guidance; aim for 50+ characters |
| `response.triage_steps` / `containment_steps` | Non-empty; two specific steps each is best practice |

Optional `custom_details` is an object of string values (forwarded as `customDetails` in compiled Sentinel ARM/YAML rules).

## Platform and NRT Rules

- **Sentinel:** use `TimeGenerated`; Scheduled rules include a schedule block.
- **M365 / Defender XDR:** use `Timestamp`; NRT rules must not contain `join`, `union`, `search *`, `externaldata`, `_GetWatchlist`, `ago()`, or `evaluate`, and must not declare a schedule.
- **Unified XDR (`m365_with_sentinel`):** when joining Sentinel and Defender XDR tables, explicitly normalize timestamps by projecting both into named columns (for example `ClickTime = Timestamp` and `LoginTime = TimeGenerated`) before time-window comparisons.

## Watchlists and Entity Mappings

- Never hardcode organization-specific IPs, ASNs, service accounts or approved apps. Use `_GetWatchlist('kv_<name>')` and list the same alias under `tuning.watchlists`.
- Column shapes live in `lib/watchlists/watchlist_schemas.json`; CSV templates and Bicep are in `lib/watchlists/csv/` and `deploy/bicep/watchlists.bicep`.
- End with `| project ...` containing only triage columns and every entity-mapping column. Prefer Account + IP for identity rules, Host + Account for endpoint rules, and Account + IP + Host for multi-surface rules.

## Quality Score Tips

The validator computes a deterministic score out of 100 and strict mode blocks below 70. To score in the 80s or higher: write an 80+ character description, include two tactics where the behaviour spans pillars, map at least two entity fields, reference at least one watchlist where appropriate, give 50+ characters of exclusion guidance, provide two triage and two containment steps, keep the query over 150 characters, bound it in time (or mark it NRT) and finish with an explicit projection or summary. See [architecture.md](architecture.md#quality-score-100-points).

## Reviewer Checklist

- Non-stub logic that matches the rule title and description
- Correct timestamp column for the platform and verified table/column names
- NRT safety (no banned operators, watchlists, lookbehind filters or schedules)
- Every entity column explicitly projected
- Thresholds or watchlist exclusions on high-volume rules, with matching `tuning.watchlists`
- Scenario-specific triage and containment steps
- Paired positive and negative fixture present and passing
