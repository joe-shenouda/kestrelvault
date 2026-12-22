# [KV-IA-033] Service Principal Authenticating to Unusual Target Resource

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled InitialAccess detection for Service Principal Authenticating to Unusual Target Resource using AADServicePrincipalSignInLogs (MITRE ATT&CK T1078.004), correlating Account (ServicePrincipalName); IP (PrimaryIP).

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AADServicePrincipalSignInLogs`
- **Entity mappings:** Account:FullName -> `ServicePrincipalName`, IP:Address -> `PrimaryIP`

## Detection Query (KQL)
```kql
AADServicePrincipalSignInLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| summarize Resources = dcount(ResourceDisplayName), ResourceList = make_set(ResourceDisplayName, 5), IPs = make_set(IPAddress, 5), SignIns = count() by ServicePrincipalName
| where Resources >= 5
| extend PrimaryIP = tostring(IPs[0])
| project ServicePrincipalName, Resources, ResourceList, PrimaryIP, SignIns
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching service principal authenticating to unusual target resource and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering AADServicePrincipalSignInLogs record(s) and pivot on ServicePrincipalName, PrimaryIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting AADServicePrincipalSignInLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
