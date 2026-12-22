# Deployment Guide

All deployment assets are included in the repository. Nothing in this guide was executed against a live tenant during the build; compiled bundles and templates were validated locally and through CI's analyzer/test harness.

## Prerequisites

- Azure subscription with an existing Microsoft Sentinel-enabled Log Analytics workspace
- Azure CLI 2.50+ (with Bicep support) for direct deployments
- Application registration with federated credentials for GitHub OIDC
- For Defender XDR: Graph application permission `CustomDetection.ReadWrite.All` with admin consent

## 1. Watchlists First

Rules reference watchlists for tuning. Provision them before enabling alerts. The sample CSVs contain placeholder values; replace them with tenant-verified data.

```bash
az deployment group create \
  --resource-group "$SENTINEL_RG" \
  --template-file deploy/bicep/watchlists.bicep \
  --parameters workspaceName="$SENTINEL_WORKSPACE"
```

See [watchlists.md](watchlists.md) for the alias/column reference.

## 2. Microsoft Sentinel

Compile locally first (or download the CI artifact):

```bash
make compile
```

This writes `deploy/compiled/sentinel_arm/kestrelvault_sentinel_bundle.json` (339 rules) and a portable YAML mirror in `deploy/compiled/sentinel_yaml/`.

### Option A - Direct ARM bundle

```bash
az deployment group create \
  --resource-group "$SENTINEL_RG" \
  --name "kestrelvault-$(date +%Y%m%d%H%M%S)" \
  --template-file deploy/compiled/sentinel_arm/kestrelvault_sentinel_bundle.json \
  --parameters workspaceName="$SENTINEL_WORKSPACE"
```

### Option B - Bicep wrapper

`deploy/bicep/analytics_rules.bicep` declares the existing workspace, deploys the compiled ARM bundle as a module, and outputs the workspace ID and target location:

```bash
az deployment group create \
  --resource-group "$SENTINEL_RG" \
  --template-file deploy/bicep/analytics_rules.bicep \
  --parameters workspaceName="$SENTINEL_WORKSPACE"
```

Only rules with `status: production` are enabled. Experimental and deprecated rules deploy disabled.

## 3. Microsoft Defender XDR

Compile payloads with `make compile`. They land in `deploy/compiled/defender_xdr_json/` (281 rules). Preview, then deploy:

```bash
python3 tools/kv_deploy_defender.py --dry-run

export KV_GRAPH_TOKEN="$(az account get-access-token --resource https://graph.microsoft.com --query accessToken -o tsv)"
python3 tools/kv_deploy_defender.py
unset KV_GRAPH_TOKEN
```

The helper lists existing custom detections, matches by client id or display name, and issues `POST` (create) or `PATCH` (update) against `/beta/security/rules/detectionRules`. It translates the compiler's canonical payload as follows:

| Compiled payload | Graph beta request field |
| :--- | :--- |
| `displayName` | `displayName` (also derives `id` such as `kv-pe-001`) |
| `isEnabled` | `status`: `enabled` / `disabled` |
| `queryCondition.queryText` | `queryCondition.queryText` |
| `schedule.period` (`0` or `1H`) | `schedule.frequency` (`PT0S` or `PT1H`) |
| `detectionAction.alertTemplate` | `detectionAction.alertTemplate` (`recommendedActions` string) |

The token is read only from `KV_GRAPH_TOKEN`, is never printed, and is never accepted as a CLI argument.

## 4. GitHub Actions CD

`.github/workflows/cd-deploy.yml` triggers on tags matching `v*` and on manual `workflow_dispatch` (dry-run defaults to true).

Configure these repository settings:

| Name | Kind | Value |
| :--- | :--- | :--- |
| `AZURE_CLIENT_ID` | Secret | Federated application (client) ID |
| `AZURE_TENANT_ID` | Secret | Tenant ID |
| `AZURE_SUBSCRIPTION_ID` | Secret | Subscription ID |
| `SENTINEL_RG` | Variable | Resource group containing the workspace |
| `SENTINEL_WORKSPACE` | Variable | Log Analytics workspace name |
| `DEFENDER_XDR_ENABLED` | Variable | Set to `true` to run the Defender XDR job (tenant licensed for Defender XDR custom detections); leave unset for Sentinel-only CD |

Grant the application:

- **Azure RBAC:** permission to deploy the ARM bundle into the resource group (for example Sentinel Contributor or equivalent).
- **Microsoft Graph application permission:** `CustomDetection.ReadWrite.All` with admin consent (only needed when `DEFENDER_XDR_ENABLED` is `true`).

Add a GitHub federated credential for this repository/environment to the app registration. The workflow jobs use the `production` environment; add required reviewers there if you want manual approval before real deployments.

- **Sentinel job:** for manual dry runs it executes `az deployment group what-if`; otherwise `az deployment group create` with the compiled ARM bundle.
- **Defender job:** runs only when the repository variable `DEFENDER_XDR_ENABLED` is `true`. For manual dry runs it calls `kv_deploy_defender.py --dry-run`; otherwise it acquires a Graph token via Azure CLI, passes it through the environment to the helper, and unsets it afterwards.

Troubleshooting: if `az account get-access-token --resource https://graph.microsoft.com` fails, verify the app role assignment and admin consent. If the Sentinel deployment fails, verify `SENTINEL_RG`/`SENTINEL_WORKSPACE` and the deployment role assignment at that resource group.

## 5. SOAR Playbooks

Two parameterized Logic App ARM templates are included:

- `deploy/playbooks/kv_revoke_entra_sessions.json` calls `POST /v1.0/users/{id}/revokeSignInSessions` for incident account entities. Grant its managed identity Graph `User.ReadWrite.All` (or a narrower role that permits session revocation).
- `deploy/playbooks/kv_isolate_mde_device.json` calls `POST /api/machines/{id}/isolate` with `Selective` isolation. Grant its managed identity the Defender for Endpoint `Machine.Isolate` permission.

```bash
az deployment group create --resource-group "$SENTINEL_RG" \
  --template-file deploy/playbooks/kv_revoke_entra_sessions.json
az deployment group create --resource-group "$SENTINEL_RG" \
  --template-file deploy/playbooks/kv_isolate_mde_device.json
```

After deployment, confirm the Logic App API connections to Microsoft Sentinel, assign the managed identity permissions, and attach the playbooks to KestrelVault incident automation rules. Automated containment should remain scoped to rules whose `response.containment_steps` endorse that action.

## 6. Watchlists, Workbook, Navigator and Sandbox Validation

- **Watchlists:** `deploy/bicep/watchlists.bicep` provisions eight aliases from sample CSV rows. Replace placeholders before production.
- **Tuning workbook:** `deploy/workbooks/kestrelvault_tuning_workbook.json` contains alert-volume, noisy-entity and connector-health panels. Deploy with `az deployment group create --resource-group "$SENTINEL_RG" --template-file deploy/workbooks/kestrelvault_tuning_workbook.json --parameters workspaceResourceId="/subscriptions/.../resourceGroups/.../providers/Microsoft.OperationalInsights/workspaces/..."`. See [SOC_HEALTH_AND_TUNING.md](SOC_HEALTH_AND_TUNING.md).
- **MITRE layer:** import `docs/mitre_navigator_layer.json` into ATT&CK Navigator.
- **Purple-team checks:** follow [PURPLE_TEAM_VALIDATION.md](PURPLE_TEAM_VALIDATION.md) only in an isolated, authorized lab.

## Rollback

- Sentinel: redeploy a previous bundle or set affected rules disabled via `status: experimental`/`deprecated` and recompile. The ARM bundle updates rules by deterministic GUID.
- Defender XDR: compiled bundles use deterministic client `id` values (`kv-*`), so re-running an earlier version updates matching rules in place. Disable a rule by compiling with a non-production status.
- Watchlists and workbook: redeploy the previous template parameters; keep CSV source files under version control.
