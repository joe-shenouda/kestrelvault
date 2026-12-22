# Changelog

## Unreleased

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
