# [KV-CA-110] Key Vault Network Restrictions Disabled Before Secret Access

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1555.006, T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled CredentialAccess detection for Key Vault Network Restrictions Disabled Before Secret Access using AzureActivity, AzureDiagnostics (MITRE ATT&CK T1555.006, T1562.001), correlating Account (identity_claim_upn_s); IP (CallerIPAddress).

## Required Telemetry
- **Connectors:** Azure Activity, Azure Monitor Diagnostic Logs
- **Tables:** `AzureActivity`, `AzureDiagnostics`
- **Entity mappings:** Account:FullName -> `identity_claim_upn_s`, IP:Address -> `CallerIPAddress`

## Detection Query (KQL)
```kql
let FirewallChanges = AzureActivity
| where TimeGenerated > ago(2h)
| where OperationNameValue in~ ("MICROSOFT.KEYVAULT/VAULTS/WRITE", "MICROSOFT.KEYVAULT/VAULTS/NETWORKACLS/WRITE", "MICROSOFT.KEYVAULT/MANAGEDHSMS/WRITE")
| where tostring(Properties) has_any ("defaultAction", "networkAcls", "publicNetworkAccess")
| project ChangeTime = TimeGenerated, VaultName = Resource, Caller, ChangeProperties = Properties
| where isnotempty(VaultName);
AzureDiagnostics
| where TimeGenerated > ago(1h)
| where ResourceProvider == "MICROSOFT.KEYVAULT"
| where OperationName in~ ("SecretGet", "KeyGet", "CertificateGet") and ResultType == "Success"
| extend VaultName = Resource
| join kind=inner (FirewallChanges) on VaultName
| where TimeGenerated between (ChangeTime .. (ChangeTime + 2h))
| project TimeGenerated, identity_claim_upn_s, CallerIPAddress, VaultName, OperationName, Caller, ChangeTime, ChangeProperties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Planned network ACL changes must be correlated with the change ticket before suppressing a matching vault name.

## Analyst Triage Steps
1. Inspect the triggering AzureActivity, AzureDiagnostics record(s) and pivot on identity_claim_upn_s, CallerIPAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting AzureActivity, AzureDiagnostics evidence for incident response, and add vetted exclusions only after owner sign-off.
