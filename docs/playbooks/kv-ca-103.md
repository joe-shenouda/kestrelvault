# [KV-CA-103] Key Vault Access Policy Modified Prior to Immediate Secret Read

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess, Persistence
- **Techniques:** T1555.006, T1098
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Correlates Key Vault access policy updates with secret retrievals by the same caller within 30 minutes.

## Required Telemetry
- **Connectors:** Azure Activity, Azure Monitor Diagnostic Logs
- **Tables:** `AzureActivity`, `AzureDiagnostics`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
let ApprovedCallers = _GetWatchlist('kv_approved_automation') | project Caller = tostring(PrincipalName);
let PolicyChanges = AzureActivity
    | where TimeGenerated > ago(1h) and ActivityStatusValue =~ "Success"
    | where OperationNameValue =~ "Microsoft.KeyVault/vaults/accessPolicies/write"
    | where Caller !in~ (ApprovedCallers)
    | project ChangeTime = TimeGenerated, Caller = tolower(Caller), Vault = tostring(Resource), CallerIpAddress;
let SecretReads = AzureDiagnostics
    | where TimeGenerated > ago(1h) and ResourceProvider == "MICROSOFT.KEYVAULT"
    | where OperationName == "SecretGet" and ResultType == "Success"
    | project ReadTime = TimeGenerated, Caller = tolower(identity_claim_upn_s), Vault = tostring(Resource);
PolicyChanges
| join kind=inner (SecretReads) on Caller, Vault
| where ReadTime between (ChangeTime .. (ChangeTime + 30m))
| project ChangeTime, ReadTime, Caller, Vault, CallerIpAddress
```

## Tuning & Exclusions
- **Watchlists:** `kv_approved_automation`
- **Guidance:** Add Terraform and CI/CD deployment principals to kv_approved_automation.

## Analyst Triage Steps
1. Confirm change authorization for the Key Vault policy modification.

## Containment Steps
1. Revert the access policy and rotate accessed secrets.
