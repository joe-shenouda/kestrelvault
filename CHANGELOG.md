# Changelog

## Unreleased

### Added

- `deployment_tier` (`core`: 87, `standard`: 321, `tuning_required`: 102) across JSON Schema v2, all 510 rules, playbooks, `docs/catalog.json`, `tools/kv_coverage_report.py`, and `--tier` / `--disabled` compiler flags (#18).
- Deterministic local KQL behavioral evaluator (`tools/kv_kql_eval.py`) and `--eval-behavior` flag in `tools/kv_test_runner.py`, expanded to **492 / 492 single-table rules (96.5% of catalog)** across `core` (86), `standard` (310), and `tuning_required` (96) with CI enforcement in `tests/test_kql_eval.py` (#18, #19, #20, #21).
- Sentinel compiler overlap suppression (`suppressionEnabled`/`suppressionDuration`) + entity-grouped `incidentConfiguration`, Defender XDR `impactedAssets`, and non-blocking hygiene warning checks in `tools/kv_verify.py` (#18).

### Changed

- Mapped all **510 / 510** rules to **151 unique MITRE ATT&CK v15 techniques** in `usecases/` and `docs/mitre_navigator_layer.json` (#18).
- Fixed 137 endpoint `AccountName` entity mappings (`FullName` -> `Name`), hardened `KV-EX-004` and `KV-LM-001`, replaced all 104 `now()` timestamp projections with `max(Timestamp)` / `max(TimeGenerated)` / `max(EmailTime)` for **0 verification warnings** across all 510 rules, and replaced all remaining templated descriptions and boilerplate playbooks (#18, #19).
- Fixed double-escaped verbatim KQL regexes in `KV-LM-047`, `KV-LM-050`, and `KV-EX-016` caught during behavioral evaluation, aligned `KV-EX-009` fixture `StatusCode` type to `int`, and refreshed `README.md` and operator docs (#20, #21).

## 1.1.0 — 2026-12-22

### Added

- Machine-readable `--json` output mode in `tools/kv_verify.py` (offline and `--analyzer-url` modes) for CI and downstream dashboards (#13).
- Coverage report CLI at `tools/kv_coverage_report.py` summarizing all 510 rules by tactic, platform, rule kind, required data connector, and MITRE ATT&CK technique with optional `--out docs/COVERAGE.md` (#12).
- Optional MITRE ATT&CK `techniques` field (`T1234` / `T1234.001`) in JSON Schema v2 (`schemas/usecase.schema.json`), populated across all 21 hand-crafted anchor rules (23 unique techniques).
- Populated ATT&CK Navigator v4.5 heatmap (`docs/mitre_navigator_layer.json`) with scored `techniques[]`, rule-ID comments, and color gradient, plus technique metadata in `docs/catalog.json` and tagged playbooks.
- Pooled `requests.Session` and `--workers N` concurrent KQLAnalyzer execution in `tools/kv_verify.py` and `tools/kv_test_runner.py`.
- CI hardened: actions pinned to commit SHAs, `ci-ok` aggregate gate (always runs and fails unless `validate` succeeded), `workflow_dispatch` trigger.
- OpenSSF Scorecard workflow, Dependabot for github-actions and pip with patch/minor auto-merge, CODEOWNERS, pull-request and issue templates.
- README baseline: centered header, OpenSSF Scorecard badge, terminal demo GIF and Contributing section.
- Public project page at https://www.shenouda.nl/kestrelvault/ with source in `docs/shenouda-page/`, demo GIF, README/docs/changelog links and the GitHub repository Website link pointed at the page.

### Changed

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
