# [KV-IA-034] Managed Identity Sign-In Originating Outside Azure Ranges

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled InitialAccess detection for Managed Identity Sign-In Originating Outside Azure Ranges using AADManagedIdentitySignInLogs (MITRE ATT&CK T1078.004), correlating Account (ServicePrincipalName); IP (IPAddress).

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AADManagedIdentitySignInLogs`
- **Entity mappings:** Account:FullName -> `ServicePrincipalName`, IP:Address -> `IPAddress`

## Detection Query (KQL)
```kql
AADManagedIdentitySignInLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| where isnotempty(IPAddress) and ipv4_is_private(IPAddress) == false
| project TimeGenerated, ServicePrincipalName, AppId, IPAddress, ResourceDisplayName, ManagedServiceIdentity, ClientCredentialType
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude documented workloads using public egress endpoints by adding their addresses to a scoped allow-list.

## Analyst Triage Steps
1. Inspect the triggering AADManagedIdentitySignInLogs record(s) and pivot on ServicePrincipalName, IPAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting AADManagedIdentitySignInLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
