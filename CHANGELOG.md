# Changelog

## 1.2.0 — 2026-12-28

### Added

- `--tactic <name>` filter in `tools/kv_verify.py` and `tools/kv_test_runner.py` to scope verification and fixture runs to a single tactic pillar (#14).
- Interactive zero-dependency GitHub Pages Detection Explorer (`docs/index.html`) and Pages deployment workflow (`.github/workflows/pages.yml`).
- Read-only local stdio MCP server (`tools/kv_mcp_server.py`) with five annotated catalog tools plus `SKILL.md`, `server.json`, and `glama.json`.
- Multi-table `join` (`inner`, `innerunique`, `leftouter`, `leftanti`, `leftsemi`) and `union` support with `extra_tables` bindings in `tools/kv_kql_eval.py`.

## 1.1.0 — 2026-12-23

### Added

- Deployment tiers: `deployment_tier` (`core`: 87, `standard`: 321, `tuning_required`: 102) across JSON Schema v2, all 510 rules, playbooks, `docs/catalog.json`, `tools/kv_coverage_report.py`, and `--tier` / `--disabled` compiler flags (#18).
- Deterministic local KQL behavioral evaluator (`tools/kv_kql_eval.py`) and `--eval-behavior` flag in `tools/kv_test_runner.py`, expanded to **492 / 492 single-table rules (96.5% of catalog)** across `core` (86), `standard` (310), and `tuning_required` (96) with CI enforcement in `tests/test_kql_eval.py` (#18, #19, #20, #21).
- Full MITRE ATT&CK v15 coverage: all **510 / 510** rules mapped to **151 unique techniques** across `usecases/`, `docs/catalog.json`, playbooks, and the populated ATT&CK Navigator v4.5 heatmap (`docs/mitre_navigator_layer.json`) with scored `techniques[]`, rule-ID comments, and color gradient.
- Optional MITRE ATT&CK `techniques` field (`T1234` / `T1234.001`) in JSON Schema v2 (`schemas/usecase.schema.json`).
- Sentinel compiler overlap suppression (`suppressionEnabled`/`suppressionDuration`) and entity-grouped `incidentConfiguration`, plus Defender XDR `impactedAssets` and mapped schedule periods (`0`, `1H`, `3H`, `12H`, `24H`) (#18).
- Non-blocking hygiene lints in `tools/kv_verify.py` for `now()` timestamp projections and endpoint `AccountName` mapped to `FullName` instead of `Name` (#18).
- Machine-readable `--json` output mode in `tools/kv_verify.py` (offline and `--analyzer-url` modes), `--report`, and pooled `requests.Session` with `--workers N` in `tools/kv_verify.py` and `tools/kv_test_runner.py` (#13, #17).
- Coverage report CLI at `tools/kv_coverage_report.py` summarizing all 510 rules by tactic, platform, rule kind, deployment tier, required data connector, and MITRE ATT&CK technique with optional `--out docs/COVERAGE.md` (#12, #18).
- CI hardened: actions pinned to commit SHAs, `ci-ok` aggregate gate (always runs and fails unless `validate` succeeded), `workflow_dispatch` trigger; OpenSSF Scorecard workflow, Dependabot for github-actions and pip with patch/minor auto-merge, CODEOWNERS, pull-request and issue templates.
- README baseline: centered header, OpenSSF Scorecard badge, terminal demo GIF, Production Highlights and Contributing sections, and zero-drift generated docs.
- Public project page at https://www.shenouda.nl/kestrelvault/ with source in `docs/shenouda-page/`, demo GIF, README/docs/changelog links and the GitHub repository Website link pointed at the page (#15, #22, #23).

### Changed

- Fixed 137 endpoint `AccountName` entity mappings (`FullName` -> `Name`), hardened `KV-EX-004` and `KV-LM-001`, replaced all 104 `now()` timestamp projections with `max(Timestamp)` / `max(TimeGenerated)` / `max(EmailTime)` for **0 verification warnings** across all 510 rules, and replaced all remaining templated descriptions and boilerplate playbooks (#18, #19).
- Fixed double-escaped verbatim KQL regexes in `KV-LM-047`, `KV-LM-050`, and `KV-EX-016` caught during behavioral evaluation, aligned `KV-EX-009` fixture `StatusCode` type to `int`, and refreshed `README.md` and operator docs (#20, #21).
- `tools/compile_sentinel.py` now forwards `techniques`/`subTechniques` and `custom_details` (`customDetails`) into compiled Sentinel ARM/YAML rules.
- `tools/compile_defender_xdr.py` and `tools/kv_deploy_defender.py` now emit and preserve `mitreTechniques`, and map scheduled `query_frequency` to valid Defender XDR periods (`0`, `1H`, `3H`, `12H`, `24H`).
- `.github/workflows/cd-deploy.yml` gates the `deploy-defender` job behind repository variable `DEFENDER_XDR_ENABLED=true` for zero-licence Sentinel-only CD by default (#16).

## 1.0.0

- Initial public release of the 510-rule KestrelVault detection catalog.
- Baseline 360 rules across Initial Access, Credential Access and Persistence.
- Expansion 150 rules across Defense Evasion, Lateral Movement and Exfiltration & Impact.
- Schema v2 contract with connector metadata, table declarations and deterministic quality gate.
- KQLAnalyzer-backed verification, 510 paired positive/negative fixtures and repair queue dispatcher.
- Sentinel ARM/YAML compilers, validated Bicep modules, Defender XDR Graph deployment helper.
- Watchlist CSV templates and Bicep provisioning, SOAR playbooks, SOC tuning workbook.
- Generated catalog, 510 analyst playbooks, MITRE Navigator layer and CI/CD workflows.
