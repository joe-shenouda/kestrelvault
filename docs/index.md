# KestrelVault Documentation

KestrelVault is a 510-rule Detection-as-Code catalog for Microsoft Sentinel and Microsoft Defender XDR, mapped to 151 MITRE ATT&CK v15 techniques and validated against JSON Schema v2, the KQLAnalyzer REST API, and local behavioral KQL evaluation.

## Coverage

| Tactic | Rules |
| :--- | :---: |
| InitialAccess | 121 |
| CredentialAccess | 121 |
| Persistence | 123 |
| DefenseEvasion | 50 |
| LateralMovement | 50 |
| Exfiltration | 50 |

## Deployment Tiers

| Tier | Rules |
| :--- | :---: |
| `core` | 87 |
| `standard` | 321 |
| `tuning_required` | 102 |

**Total rules:** 510 | **MITRE ATT&CK v15 techniques:** 151

## Start Here

- [Project page](https://www.shenouda.nl/kestrelvault/) - public overview on shenouda.nl.
- [Full Detection Catalog](CATALOG.md) - every rule with a per-rule analyst playbook.
- [Architecture](architecture.md) - source tree, compilers, validation pipeline and quality model.
- [Rule Authoring Guide](rule-authoring.md) - schema v2 fields, deployment tiers, NRT constraints and the fixture workflow.
- [Deployment Guide](deployment.md) - Sentinel, Defender XDR, watchlists, SOAR playbooks and workbook.
- [Interoperability](interoperability.md) - KQLAnalyzer, FalconForge-style pipelines and Graph Security payloads.
- [Watchlists](watchlists.md) - CSV templates and one-command Bicep provisioning.
- [Testing and Fixtures](testing.md) - 510 paired fixtures (492/492 single-table behavioral KQL tests), test runner and repair queue.
- [SOC Health and Tuning](SOC_HEALTH_AND_TUNING.md) - deployable workbook and tuning workflow.
- [Purple Team Validation](PURPLE_TEAM_VALIDATION.md) - non-destructive lab checks for selected rules.
- [MITRE Navigator Layer](mitre_navigator_layer.json) - ATT&CK Navigator v4.5 coverage heatmap across all 510 rules.
- **Coverage Report** - run `python3 tools/kv_coverage_report.py` (or `--out docs/COVERAGE.md`) for counts by tactic, platform, deployment tier, required data connector and MITRE technique.
