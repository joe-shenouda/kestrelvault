# [KV-IA-119] Azure Bastion Session Established From Unrecognized Network

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1133, T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled InitialAccess detection for Azure Bastion Session Established From Unrecognized Network using MicrosoftAzureBastionAuditLogs (MITRE ATT&CK T1133, T1562.001), correlating Account (UserEmail); IP (ClientIpAddress).

## Required Telemetry
- **Connectors:** Azure Bastion
- **Tables:** `MicrosoftAzureBastionAuditLogs`
- **Entity mappings:** Account:FullName -> `UserEmail`, IP:Address -> `ClientIpAddress`

## Detection Query (KQL)
```kql
let TrustedIPs = _GetWatchlist('kv_trusted_ips') | project IPAddress = tostring(IPAddress);
MicrosoftAzureBastionAuditLogs
| where TimeGenerated > ago(1h)
| where isnotempty(ClientIpAddress) and ClientIpAddress !in (TrustedIPs)
| project TimeGenerated, UserName, UserEmail, ClientIpAddress, TargetResourceId, TargetVMIPAddress, OperationName
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_ips`
- **Guidance:** Add known corporate and support-provider egress addresses to kv_trusted_ips after review.

## Analyst Triage Steps
1. Inspect the triggering MicrosoftAzureBastionAuditLogs record(s) and pivot on UserEmail, ClientIpAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting MicrosoftAzureBastionAuditLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
