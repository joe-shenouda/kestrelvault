# [KV-CA-110] Key Vault Network Restrictions Disabled Before Secret Access

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1555.006, T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Key Vault Network Restrictions Disabled Before Secret Access. The rule analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
1. Review the key vault network restrictions disabled before secret access network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for key vault network restrictions disabled before secret access.
