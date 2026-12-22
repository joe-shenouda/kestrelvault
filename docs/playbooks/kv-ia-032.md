# [KV-IA-032] Service Principal Sign-In From Untrusted External IP

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled InitialAccess detection for Service Principal Sign-In From Untrusted External IP using AADServicePrincipalSignInLogs (MITRE ATT&CK T1078.004), correlating Account (ServicePrincipalName); IP (IPAddress).

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AADServicePrincipalSignInLogs`
- **Entity mappings:** Account:FullName -> `ServicePrincipalName`, IP:Address -> `IPAddress`

## Detection Query (KQL)
```kql
let TrustedASNs = _GetWatchlist('kv_trusted_asns') | project ASN = tostring(AutonomousSystemNumber);
let TrustedIPs = _GetWatchlist('kv_trusted_ips') | project IPAddress = tostring(IPAddress);
AADServicePrincipalSignInLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| extend ASN = tostring(AutonomousSystemNumber)
| where isnotempty(ASN) and ASN !in (TrustedASNs)
| where IPAddress !in (TrustedIPs) and isnotempty(IPAddress)
| project TimeGenerated, ServicePrincipalName, AppId, IPAddress, ASN, ResourceDisplayName, ClientCredentialType
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_asns`, `kv_trusted_ips`
- **Guidance:** Add sanctioned automation egress IPs to kv_trusted_ips and approved workloads to kv_approved_automation.

## Analyst Triage Steps
1. Inspect the triggering AADServicePrincipalSignInLogs record(s) and pivot on ServicePrincipalName, IPAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting AADServicePrincipalSignInLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
