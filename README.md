<div align="center">

# KestrelVault

**510 validated KQL detection rules for Microsoft Sentinel and Microsoft Defender XDR — with paired fixtures, compilers, Bicep, SOAR playbooks and CI/CD.**

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![CI](https://github.com/joe-shenouda/kestrelvault/actions/workflows/ci-validate.yml/badge.svg)](https://github.com/joe-shenouda/kestrelvault/actions/workflows/ci-validate.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/joe-shenouda/kestrelvault/badge)](https://securityscorecards.dev/viewer/?uri=github.com/joe-shenouda/kestrelvault)
[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB.svg)](https://www.python.org/)
[![KQLAnalyzer validated](https://img.shields.io/badge/KQLAnalyzer-validated-brightgreen.svg)](vendor/KQLAnalyzer)

![KestrelVault validating 510 KQL rules, compiling Sentinel and Defender bundles and building the catalog](docs/assets/demo.gif)

</div>

---

**KestrelVault** is an open-source, production-oriented detection catalog of **510 KQL rules** for **Microsoft Sentinel**, **Microsoft Defender XDR**, and unified XDR environments. Every rule is a validated YAML contract that compiles to Sentinel ARM/YAML deployment bundles and Defender XDR Graph Security payloads, with paired positive and negative test fixtures and a per-rule analyst playbook.

**Project page:** [www.shenouda.nl/kestrelvault](https://www.shenouda.nl/kestrelvault/) &middot; **Source and issues:** [github.com/joe-shenouda/kestrelvault](https://github.com/joe-shenouda/kestrelvault)

## Coverage Overview

| Tactic Pillar | ID Range | Count | Primary Surfaces | Target Platforms |
| :--- | :--- | :---: | :--- | :--- |
| **Initial Access** | `KV-IA-001` - `KV-IA-120` | 120 | Sign-ins, OAuth/guest access, email and Teams lures, browser/archive delivery, RMM/tunnels, cloud perimeter | Sentinel, Defender XDR (NRT), Unified XDR |
| **Credential Access** | `KV-CA-001` - `KV-CA-120` | 120 | Session/token replay, MFA fatigue, password spray, endpoint credential stores, directory/Kerberos/ADCS, Key Vault and CI/CD secrets | Sentinel, Defender XDR (NRT), Unified XDR |
| **Persistence** | `KV-PE-001` - `KV-PE-120` | 120 | App credentials, federated trust, MFA and role grants, mailbox rules, workflow automation, services/tasks/startup, Azure control plane | Sentinel, Defender XDR (NRT), Unified XDR |
| **Defense Evasion** | `KV-DE-001` - `KV-DE-050` | 50 | Security tool tampering, log clearing, proxy execution, cloud audit suppression | Sentinel, Defender XDR (NRT), Unified XDR |
| **Lateral Movement** | `KV-LM-001` - `KV-LM-050` | 50 | Remote service/WMI/WinRM execution, SMB admin shares, SSH/RDP pivoting, cloud cross-subscription movement | Sentinel, Defender XDR (NRT), Unified XDR |
| **Exfiltration & Impact** | `KV-EX-001` - `KV-EX-050` | 50 | Bulk cloud/SharePoint egress, archive staging, backup destruction, shadow copy deletion, ransomware behaviour | Sentinel, Defender XDR (NRT), Unified XDR |

**Totals:** 510 rules | 339 Sentinel-compiled | 281 Defender XDR-compiled | 510 positive/negative fixtures (1,020 rows) | 510 analyst playbooks | average quality score **85.1/100** (minimum gate 70).

Every production rule carries a paired positive and negative fixture under `tests/fixtures/`, a generated playbook, and declared data connectors and tables under schema v2. The catalog includes 21 hand-crafted anchor rules across identity, endpoint, email, directory, cloud and expansion tactics.

## Quick Start (3-Command Local Validation)

```bash
make setup && make up
make verify
make compile
```

Then run the remaining local gates:

```bash
make manifests     # pre-flight the six CSV manifests
make test          # 510 positive/negative fixtures against KQLAnalyzer
make docs          # CATALOG.md, 510 playbooks, MITRE Navigator layer, catalog.json
make autofix       # build/repair_queue.json (exits 0 when all buckets are empty)
python3 tools/kv_coverage_report.py   # coverage breakdown by tactic, platform, connector and MITRE technique
```

Requirements: Python 3.12+, Docker Compose v2, Git (with submodule support), and GNU Make on Linux/macOS/WSL. The KQLAnalyzer service is built from the pinned upstream submodule at `vendor/KQLAnalyzer` and served at `http://localhost:8000` (override with `KV_ANALYZER_URL`).

## Validation Pipeline

| Gate | Tool | What It Enforces |
| :--- | :--- | :--- |
| Schema v2 | `tools/kv_verify.py` | Required fields, optional MITRE `techniques`, enums, ID/GUID uniqueness, schedule guards (`--json` stdout mode, `--workers N` concurrency) |
| Stub detection | `tools/kv_verify.py` | Rejects default scaffold queries from `kv_bulk_materialize.py` |
| Table consistency | `tools/kv_verify.py` | Declared `tables` appear in query; analyzer-referenced tables are declared |
| NRT safety | `tools/kv_verify.py` | Blocks `join`, `union`, `search *`, `externaldata`, `_GetWatchlist`, `ago()`, `evaluate`, and schedules on NRT rules |
| Watchlist alignment | `tools/kv_verify.py` | `tuning.watchlists` exactly matches `_GetWatchlist()` calls; every alias has a schema |
| KQL semantics | KQLAnalyzer REST API | Parsing errors plus every entity-mapping column in `output_columns` |
| Quality scoring | `tools/kv_verify.py` | Deterministic 0-100 score; strict mode blocks below 70 |
| Fixture harness | `tools/kv_test_runner.py` | Wraps each query in positive and negative `datatable()` blocks and validates both (`--workers N`, `--eval-behavior` local KQL logic evaluation via `tools/kv_kql_eval.py`) |
| Manifest pre-flight | `tools/kv_check_manifests.py` | CSV headers, ID/slug syntax, uniqueness, name lengths, platform/kind values |
| Repair dispatch | `tools/kv_autofix_dispatch.py` | Buckets any failures into `build/repair_queue.json` and exits non-zero until the queue is empty |
| Coverage report | `tools/kv_coverage_report.py` | Markdown breakdown by tactic, platform, deployment tier, required data connector, and MITRE ATT&CK technique (`--out docs/COVERAGE.md`) |

## Continuous Integration

`.github/workflows/ci-validate.yml` runs the full pipeline on Ubuntu (Python 3.12): unit tests, manifest pre-flight, Dockerized KQLAnalyzer startup, strict schema/quality/NRT/KQL verification, all 510 fixtures (including behavioral KQL evaluation), Sentinel + Defender XDR compilation, the documentation drift check and the repair-queue dry run, then aggregates everything behind a required `ci-ok` check. `.github/workflows/cd-deploy.yml` builds deployment payloads and deploys to Azure via OIDC (manual dispatch is dry-run by default; see CD Configuration below).

## Deployment

- **Staged rollout tiers:** Every rule carries a `deployment_tier` (`core`, `standard`, or `tuning_required`). Start safely in production by compiling only the high-confidence starter pack or deploying in audit/disabled mode: `python3 tools/compile_sentinel.py --tier core --disabled` and `python3 tools/compile_defender_xdr.py --tier core --disabled`.
- **Microsoft Sentinel:** Deploy `deploy/compiled/sentinel_arm/kestrelvault_sentinel_bundle.json` with Azure CLI, wrap it with `deploy/bicep/analytics_rules.bicep`, or use `.github/workflows/cd-deploy.yml`. Scheduled rules include overlap suppression (`suppressionEnabled`/`suppressionDuration`) and entity-based `incidentConfiguration`. A portable YAML mirror is written to `deploy/compiled/sentinel_yaml/`.
- **Microsoft Defender XDR:** Compiled payloads live in `deploy/compiled/defender_xdr_json/` with derived `impactedAssets` and `mitreTechniques`. `tools/kv_deploy_defender.py` translates the canonical payload to the current Graph beta custom-detection contract (`id`, `status`, `schedule.frequency`) and upserts idempotently.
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
- `tests/` - Unit/integration tests and `tests/fixtures/` with one positive/negative fixture per rule.
- `lib/watchlists/` - Watchlist schemas and ready-to-import CSV templates.
- `deploy/` - Bicep modules, compiled outputs (generated, git-ignored), SOAR playbooks, tuning workbook and validation reports.
- `docs/` - Generated `CATALOG.md`, 510 playbooks, MITRE layer, `catalog.json`, operator guides and the project page source under `docs/shenouda-page/`.
- `vendor/KQLAnalyzer/` - Pinned upstream KQLAnalyzer submodule used by the local REST service.

## Adding or Changing a Rule

See [docs/rule-authoring.md](docs/rule-authoring.md) and [KQL_SCHEMA_AND_STYLE_GUIDE.md](KQL_SCHEMA_AND_STYLE_GUIDE.md). Production changes require all gates to pass, including the fixture harness, manifest pre-flight and documentation drift check. Never commit scaffold placeholder queries.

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
