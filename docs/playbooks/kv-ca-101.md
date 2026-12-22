# [KV-CA-101] Anomalous Bulk Secret Retrieval From Azure Key Vault

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1555.006
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Identifies principals retrieving an unusually high volume of distinct secrets from a Key Vault.

## Required Telemetry
- **Connectors:** Azure Monitor Diagnostic Logs
- **Tables:** `AzureDiagnostics`
- **Entity mappings:** Account:FullName -> `identity_claim_upn_s`, IP:Address -> `CallerIPAddress`

## Detection Query (KQL)
```kql
let ApprovedPrincipals = _GetWatchlist('kv_approved_automation') | project Principal = tostring(PrincipalName);
AzureDiagnostics
| where TimeGenerated > ago(1h) and ResourceProvider == "MICROSOFT.KEYVAULT"
| where OperationName == "SecretGet" and ResultType == "Success"
| where identity_claim_upn_s !in~ (ApprovedPrincipals)
| summarize SecretCount = dcount(id_s), Vaults = make_set(Resource, 5) by CallerIPAddress, identity_claim_upn_s
| where SecretCount >= 15
| project identity_claim_upn_s, CallerIPAddress, SecretCount, Vaults
```

## Tuning & Exclusions
- **Watchlists:** `kv_approved_automation`
- **Guidance:** Register authorized secret-sync service principals in kv_approved_automation.

## Analyst Triage Steps
1. Verify whether the caller belongs to an authorized deployment pipeline.

## Containment Steps
1. Revoke Key Vault access policies and rotate accessed secrets.
