<div align="center">

# KestrelVault

**510 KQL detection rules for Microsoft Sentinel and Microsoft Defender XDR — 100% MITRE ATT&CK v15 mapped, 0 verification warnings, 492/492 single-table behavioral KQL tests, deployment tiers, compilers, Bicep, SOAR playbooks, and CI/CD.**

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![CI](https://github.com/joe-shenouda/kestrelvault/actions/workflows/ci-validate.yml/badge.svg)](https://github.com/joe-shenouda/kestrelvault/actions/workflows/ci-validate.yml)
[![OpenSSF Scorecard](https://raw.githubusercontent.com/joe-shenouda/joe-shenouda/main/assets/badges/scorecard-kestrelvault.svg)](https://securityscorecards.dev/viewer/?uri=github.com/joe-shenouda/kestrelvault)
[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB.svg)](https://www.python.org/)
[![KQLAnalyzer validated](https://img.shields.io/badge/KQLAnalyzer-510%2F510%20passed%20%7C%200%20warnings-brightgreen.svg)](vendor/KQLAnalyzer)
[![Behavioral KQL Tests](https://img.shields.io/badge/Behavioral%20KQL%20Tests-492%2F492%20single--table-brightgreen.svg)](docs/testing.md)
[![MITRE ATT&CK v15](https://img.shields.io/badge/MITRE%20ATT%26CK%20v15-151%20techniques-blue.svg)](docs/mitre_navigator_layer.json)

![KestrelVault Detection Explorer ATT&CK v15 technique density heatmap](docs/assets/screenshot.png)

![KestrelVault interactive explorer demo: Rule Explorer, ATT&CK heatmap, connector simulator and bundle builder](docs/assets/demo.gif)

</div>

---

**KestrelVault** is an open-source, production-ready Detection-as-Code catalog of **510 KQL rules** for **Microsoft Sentinel**, **Microsoft Defender XDR**, and unified XDR environments. Every rule is a Schema v2 YAML contract validated with **0 errors and 0 warnings**, mapped to **MITRE ATT&CK v15**, classified by rollout tier, backed by paired positive/negative test fixtures, and paired with a rule-specific analyst playbook.

**Project page:** [www.shenouda.nl/kestrelvault](https://www.shenouda.nl/kestrelvault/) &middot; **Source and issues:** [github.com/joe-shenouda/kestrelvault](https://github.com/joe-shenouda/kestrelvault)

## Production Highlights

- **Zero-warning verification (510/510 rules):** Every rule passes strict JSON Schema v2, NRT safety, watchlist alignment, hygiene checks (no `now()` timestamp projections; endpoint `AccountName` mapped to `Name`), and Dockerized `KQLAnalyzer` semantic validation with **0 errors and 0 warnings** (average quality **85.1/100**).
- **Behavioral KQL proof (492/492 single-table rules — 96.5% of catalog):** Deterministic local KQL execution (`tools/kv_kql_eval.py`) runs in CI across every single-table rule in `core` (86/86), `standard` (310/310), and `tuning_required` (96/96) — verifying that realistic attack telemetry fires, mapped entities are populated, and benign/watchlist-excluded rows stay silent — alongside 510/510 `KQLAnalyzer` fixture validations.
- **Full MITRE ATT&CK v15 coverage (510/510 rules, 151 unique techniques):** Every rule declares ATT&CK techniques/sub-techniques, compiled into Sentinel ARM/YAML, Defender XDR payloads, an interactive Navigator v4.5 heatmap (`docs/mitre_navigator_layer.json`), and CLI coverage reports (`tools/kv_coverage_report.py`).
- **Safe staged rollout via deployment tiers:** Rules are segmented into `core` (87), `standard` (321), and `tuning_required` (102), with `--tier` and `--disabled` compiler flags, Sentinel overlap suppression (`suppressionEnabled`/`suppressionDuration`) and entity-grouped `incidentConfiguration`, and Defender XDR `impactedAssets` + dynamic period resolution.
- **Rule-specific playbooks & zero doc drift:** All 510 rules carry concrete descriptions and actionable triage/containment steps (zero templated boilerplate), auto-rendered into `docs/playbooks/` and `docs/catalog.json` and drift-checked in CI (`tools/build_docs.py --check`).

## Coverage Overview

| Tactic Pillar | ID Range | Count | Primary Surfaces | Target Platforms |
| :--- | :--- | :---: | :--- | :--- |
| **Initial Access** | `KV-IA-001` - `KV-IA-120` | 120 | Sign-ins, OAuth/guest access, email and Teams lures, browser/archive delivery, RMM/tunnels, cloud perimeter | Sentinel, Defender XDR (NRT), Unified XDR |
| **Credential Access** | `KV-CA-001` - `KV-CA-120` | 120 | Session/token replay, MFA fatigue, password spray, endpoint credential stores, directory/Kerberos/ADCS, Key Vault and CI/CD secrets | Sentinel, Defender XDR (NRT), Unified XDR |
| **Persistence** | `KV-PE-001` - `KV-PE-120` | 120 | App credentials, federated trust, MFA and role grants, mailbox rules, workflow automation, services/tasks/startup, Azure control plane | Sentinel, Defender XDR (NRT), Unified XDR |
| **Defense Evasion** | `KV-DE-001` - `KV-DE-050` | 50 | Security tool tampering, log clearing, proxy execution, cloud audit suppression | Sentinel, Defender XDR (NRT), Unified XDR |
| **Lateral Movement** | `KV-LM-001` - `KV-LM-050` | 50 | Remote service/WMI/WinRM execution, SMB admin shares, SSH/RDP pivoting, cloud cross-subscription movement | Sentinel, Defender XDR (NRT), Unified XDR |
| **Exfiltration & Impact** | `KV-EX-001` - `KV-EX-050` | 50 | Bulk cloud/SharePoint egress, archive staging, backup destruction, shadow copy deletion, ransomware behaviour | Sentinel, Defender XDR (NRT), Unified XDR |

### Deployment Tiers

| Tier | Rules | Behavioral Fixtures | Recommended Rollout |
| :--- | :---: | :---: | :--- |
| **`core`** | 87 | 86 / 86 single-table | Day-one high-confidence detections (`--tier core`) |
| **`standard`** | 321 | 310 / 310 single-table | Phase-two broad coverage after baseline review (`--tier standard`) |
| **`tuning_required`** | 102 | 96 / 96 single-table | Volume/anomaly detections; deploy in audit mode first (`--tier tuning_required --disabled`) |

**Totals:** 510 rules | 339 Sentinel-compiled | 281 Defender XDR-compiled | 151 unique MITRE ATT&CK v15 techniques | 510 paired fixtures (**492** behavioral + 18 multi-table schema/syntax) | 510 rule-specific analyst playbooks | **0 errors, 0 warnings** | average quality score **85.1/100** (minimum gate 70).

## Quick Start (3-Command Local Validation)

```bash
make setup && make up
make verify
make compile
```

Then run the remaining local gates and utilities:

```bash
make manifests                                                # pre-flight the six CSV manifests
make test                                                     # 510 fixtures against KQLAnalyzer
python3 tools/kv_test_runner.py --eval-behavior               # deterministic behavioral KQL evaluation (492 single-table rules)
python3 tools/kv_verify.py --strict --json                    # machine-readable verification report (0 errors, 0 warnings)
make docs                                                     # CATALOG.md, 510 playbooks, MITRE Navigator layer, catalog.json
make autofix                                                  # build/repair_queue.json (exits 0 when all buckets are empty)
python3 tools/kv_coverage_report.py                           # coverage by tactic, tier, platform, connector and MITRE technique
python3 tools/compile_sentinel.py --tier core --disabled      # compile high-confidence starter pack in audit mode
python3 tools/compile_defender_xdr.py --tier core --disabled  # compile Defender XDR starter pack in audit mode
```

Requirements: Python 3.12+, Docker Compose v2, Git (with submodule support), and GNU Make on Linux/macOS/WSL. The KQLAnalyzer service is built from the pinned upstream submodule at `vendor/KQLAnalyzer` and served at `http://localhost:8000` (override with `KV_ANALYZER_URL`).

## Validation Pipeline

| Gate | Tool | What It Enforces |
| :--- | :--- | :--- |
| Schema v2 | `tools/kv_verify.py` | Required fields, `deployment_tier`, MITRE `techniques`, enums, ID/GUID uniqueness, schedule guards (`--json` stdout mode, `--workers N` concurrency) |
| Stub & hygiene checks | `tools/kv_verify.py` | Rejects scaffold placeholders; flags `now()` timestamp projections and mismatched endpoint `AccountName` identifiers (`0 warnings` enforced in tests) |
| Table consistency | `tools/kv_verify.py` | Declared `tables` appear in query; analyzer-referenced tables are declared |
| NRT safety | `tools/kv_verify.py` | Blocks `join`, `union`, `search *`, `externaldata`, `_GetWatchlist`, `ago()`, `evaluate`, and schedules on NRT rules |
| Watchlist alignment | `tools/kv_verify.py` | `tuning.watchlists` exactly matches `_GetWatchlist()` calls; every alias has a schema |
| KQL semantics | KQLAnalyzer REST API | Parsing errors plus every entity-mapping column in `output_columns` |
| Quality scoring | `tools/kv_verify.py` | Deterministic 0-100 score; strict mode blocks below 70 |
| Behavioral & fixture harness | `tools/kv_test_runner.py` & `tools/kv_kql_eval.py` | Validates all 510 fixtures against KQLAnalyzer (`--workers N`) and executes 492/492 single-table KQL pipelines locally (`--eval-behavior`) against watchlist CSVs to prove positive hits and negative silence |
| Manifest pre-flight | `tools/kv_check_manifests.py` | CSV headers, ID/slug syntax, uniqueness, name lengths, platform/kind values |
| Repair dispatch | `tools/kv_autofix_dispatch.py` | Buckets any failures into `build/repair_queue.json` and exits non-zero until the queue is empty |
| Coverage report | `tools/kv_coverage_report.py` | Markdown breakdown by tactic, platform, deployment tier, required data connector, and MITRE ATT&CK technique (`--out docs/COVERAGE.md`) |

## Continuous Integration

`.github/workflows/ci-validate.yml` runs the full pipeline on Ubuntu (Python 3.12): `pytest -q` (unit tests, 0-warning catalog gate, and all **492** behavioral KQL fixtures), manifest pre-flight, Dockerized KQLAnalyzer startup, strict schema/quality/NRT/KQL verification across all 510 rules, all 510 fixtures against KQLAnalyzer, Sentinel + Defender XDR compilation, the documentation drift check (`build_docs.py --check`), and the repair-queue dry run — aggregated behind a required `ci-ok` check alongside CodeQL and OpenSSF Scorecard. `.github/workflows/cd-deploy.yml` builds deployment payloads and deploys to Azure via OIDC (manual dispatch is dry-run by default; see CD Configuration below).

## Detection Explorer, MCP Server and Agent Skill

- **Interactive Detection Explorer & Deployment Studio:** [www.shenouda.nl/kestrelvault/explorer](https://www.shenouda.nl/kestrelvault/explorer/) (`docs/index.html` + `docs/explorer.js`, zero dependencies, deployed by `.github/workflows/pages.yml`) searches all 510 rules and adds an **Interactive MITRE ATT&CK v15 Heatmap** (click-to-filter + custom filtered Navigator v4.5 JSON export), **Connector Readiness Simulator**, **Purple-Team Validation Scorecard**, and a **1-Click Deployment Bundle Builder** (Sentinel/Defender CLI rollout script, Bicep parameters, and deduplicated YAML manifest).
- **Read-only MCP server:** `python3 tools/kv_mcp_server.py` exposes five annotated catalog tools: `kv_search_rules`, `kv_get_rule`, `kv_coverage_by_connector`, `kv_recommend_tier_pack` and `kv_mitre_technique_lookup`, with `server.json`, `glama.json` and a `SKILL.md` for agent clients.
- **Tactic filter:** pass `--tactic <name>` (`initial_access`, `credential_access`, `persistence`, `defense_evasion`, `lateral_movement`, `exfiltration_impact`) to `tools/kv_verify.py` or `tools/kv_test_runner.py` to scope verification and fixture runs to one tactic pillar.
- **Multi-table evaluator:** `tools/kv_kql_eval.py` evaluates `join` (`inner`, `innerunique`, `leftouter`, `leftanti`, `leftsemi`) and `union` with `extra_tables` bindings.

## Deployment

- **Staged rollout tiers:** Every rule carries a `deployment_tier` (`core`, `standard`, or `tuning_required`). Start safely in production by compiling only the high-confidence starter pack or deploying in audit/disabled mode: `python3 tools/compile_sentinel.py --tier core --disabled` and `python3 tools/compile_defender_xdr.py --tier core --disabled`.
- **Microsoft Sentinel:** Deploy `deploy/compiled/sentinel_arm/kestrelvault_sentinel_bundle.json` with Azure CLI, wrap it with `deploy/bicep/analytics_rules.bicep`, or use `.github/workflows/cd-deploy.yml`. Scheduled rules include overlap suppression (`suppressionEnabled`/`suppressionDuration`), entity-based `incidentConfiguration`, MITRE `techniques`/`subTechniques`, and `customDetails`. A portable YAML mirror is written to `deploy/compiled/sentinel_yaml/`.
- **Microsoft Defender XDR:** Compiled payloads live in `deploy/compiled/defender_xdr_json/` with derived `impactedAssets`, `mitreTechniques`, and mapped schedule periods (`0`, `1H`, `3H`, `12H`, `24H`). `tools/kv_deploy_defender.py` translates the canonical payload to the current Graph beta custom-detection contract (`id`, `status`, `schedule.frequency`) and upserts idempotently.
- **Watchlists:** Provision `deploy/bicep/watchlists.bicep` after replacing the sample rows; CSV templates are in `lib/watchlists/csv/`. See [docs/watchlists.md](docs/watchlists.md).
- **SOAR automation:** Parameterized Logic App templates in `deploy/playbooks/` revoke Entra sessions and isolate Defender-managed devices.
- **SOC tuning:** Deploy `deploy/workbooks/kestrelvault_tuning_workbook.json` for alert volume, noisy-entity and connector-health panels.
- **Sandbox validation:** Non-destructive purple-team checks are documented in [docs/PURPLE_TEAM_VALIDATION.md](docs/PURPLE_TEAM_VALIDATION.md). Run them only in an isolated lab you are authorized to use.

### CD Configuration

`.github/workflows/cd-deploy.yml` runs on version tags `v*` and on manual `workflow_dispatch` (dry-run by default). Configure:

| Setting | Type | Purpose |
| :--- | :--- | :--- |
| `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID` | Secrets | Azure OIDC login for Sentinel deployment and Graph token acquisition |
| `SENTINEL_RG`, `SENTINEL_WORKSPACE` | Variables | Target Log Analytics workspace for the Sentinel ARM bundle |
| `DEFENDER_XDR_ENABLED` | Variable | Set to `true` to run the Defender XDR job; leave unset on a tenant without Defender XDR custom detections (Sentinel-only CD) |
| Azure RBAC on the resource group | Permission | Sentinel Contributor or equivalent deployment rights |
| Graph application permission `CustomDetection.ReadWrite.All` | Permission | Create or update Defender XDR custom detections; admin consent required; only needed when `DEFENDER_XDR_ENABLED` is `true` |
| GitHub environment `production` | Protection | Optional required reviewers before real deployments |

Failure-path troubleshooting: a Graph token failure usually means the app registration lacks the Graph app role or admin consent; a Sentinel failure usually means missing resource-group RBAC or a wrong workspace variable. Both jobs support dry-run output before changing a tenant. The Defender XDR job is skipped unless the `DEFENDER_XDR_ENABLED` repository variable is `true`.

## Repository Structure

- `usecases/` - Source-of-truth `usecase.yaml` rules organized by tactic domain.
- `schemas/usecase.schema.json` - JSON Schema v2 contract, including `required_data_connectors`, `tables`, `deployment_tier`, and MITRE `techniques`.
- `tools/` - Validator (`kv_verify.py`), compilers (`compile_sentinel.py`, `compile_defender_xdr.py`), fixture runner (`kv_test_runner.py`), behavioral KQL evaluator (`kv_kql_eval.py`), coverage report (`kv_coverage_report.py`), docs generator (`build_docs.py`), manifest validator (`kv_check_manifests.py`), bulk materializer (`kv_bulk_materialize.py`), scaffolder (`kv_scaffold.py`), repair dispatcher (`kv_autofix_dispatch.py`), and Defender deploy helper (`kv_deploy_defender.py`).
- `manifests/` - Six full CSV manifests covering all 510 rules.
- `tests/` - Unit/integration tests and `tests/fixtures/` with 510 paired fixtures (492 marked `"behavioral": true`).
- `lib/watchlists/` - Watchlist schemas and ready-to-import CSV templates.
- `deploy/` - Bicep modules, compiled outputs (generated, git-ignored), SOAR playbooks, tuning workbook and validation reports.
- `docs/` - Generated `CATALOG.md`, 510 playbooks, MITRE Navigator v4.5 layer, `catalog.json`, operator guides and the project page source under `docs/shenouda-page/`.
- `vendor/KQLAnalyzer/` - Pinned upstream KQLAnalyzer submodule used by the local REST service.

## Adding or Changing a Rule

See [docs/rule-authoring.md](docs/rule-authoring.md) and [KQL_SCHEMA_AND_STYLE_GUIDE.md](KQL_SCHEMA_AND_STYLE_GUIDE.md). Production changes require all gates to pass with **0 errors and 0 warnings**, including behavioral fixture evaluation (`--eval-behavior`), manifest pre-flight, and the documentation drift check. Never commit scaffold placeholder queries.

## Documentation

- [Project page](https://www.shenouda.nl/kestrelvault/)
- [Documentation index](docs/index.md)
- [Full detection catalog](docs/CATALOG.md)
- [Architecture](docs/architecture.md)
- [Rule authoring](docs/rule-authoring.md)
- [Deployment](docs/deployment.md)
- [Interoperability](docs/interoperability.md)
- [Watchlists](docs/watchlists.md)
- [Testing and fixtures](docs/testing.md)
- [SOC health and tuning](docs/SOC_HEALTH_AND_TUNING.md)
- [Purple team validation](docs/PURPLE_TEAM_VALIDATION.md)
- [Contributing](CONTRIBUTING.md) and [Security policy](SECURITY.md)

## Trademarks and Upstream Projects

KestrelVault is an independent community catalog and is not affiliated with or endorsed by Microsoft or FalconForce. Microsoft Sentinel, Microsoft Defender XDR, Azure and Microsoft Graph are trademarks of Microsoft Corporation. KQLAnalyzer is an upstream open-source project by FalconForce used as a pinned validation dependency; see `vendor/KQLAnalyzer` for its source. Detection logic is defensive and provided as-is for authorized security operations and testing.

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for the rule-authoring workflow, schema rules and local gates (start with [docs/rule-authoring.md](docs/rule-authoring.md)). Release history lives in [CHANGELOG.md](CHANGELOG.md), and questions or ideas are welcome in [Discussions](https://github.com/joe-shenouda/kestrelvault/discussions).

## License

Licensed under the **Apache License 2.0**. See [LICENSE](LICENSE) for details.
