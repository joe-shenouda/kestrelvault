# Changelog

## Unreleased

### Added

- CI hardened: actions pinned to commit SHAs, `ci-ok` aggregate gate (always runs and fails unless `validate` succeeded), workflow_dispatch trigger.
- OpenSSF Scorecard workflow, Dependabot for github-actions and pip with patch/minor auto-merge, CODEOWNERS, pull-request and issue templates.
- README baseline: centered header, OpenSSF Scorecard badge, terminal demo GIF and Contributing section.
- Public project page at https://www.shenouda.nl/kestrelvault/ with source in `docs/shenouda-page/`, demo GIF, README/docs/changelog links and the GitHub repository Website link pointed at the page.

## 1.0.0

- Initial public release of the 510-rule KestrelVault detection catalog.
- Baseline 360 rules across Initial Access, Credential Access and Persistence.
- Expansion 150 rules across Defense Evasion, Lateral Movement and Exfiltration & Impact.
- Schema v2 contract with connector metadata, table declarations and deterministic quality gate.
- KQLAnalyzer-backed verification, 510 paired positive/negative fixtures and repair queue dispatcher.
- Sentinel ARM/YAML compilers, validated Bicep modules, Defender XDR Graph deployment helper.
- Watchlist CSV templates and Bicep provisioning, SOAR playbooks, SOC tuning workbook.
- Generated catalog, 510 analyst playbooks, MITRE Navigator layer and CI/CD workflows.
