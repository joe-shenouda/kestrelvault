# [KV-IA-038] Workload Identity Flagged for Risky Sign-In Behavior

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled InitialAccess detection for Workload Identity Flagged for Risky Sign-In Behavior using AADServicePrincipalSignInLogs (MITRE ATT&CK T1078.004), correlating Account (ServicePrincipalName).

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AADServicePrincipalSignInLogs`
- **Entity mappings:** Account:FullName -> `ServicePrincipalName`

## Detection Query (KQL)
```kql
AADServicePrincipalSignInLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| summarize TimeGenerated = max(TimeGenerated), Locations = dcount(Location), LocationList = make_set(Location, 5), IPs = dcount(IPAddress), SignIns = count() by ServicePrincipalName
| where Locations >= 2 and IPs >= 2
| project TimeGenerated, ServicePrincipalName, Locations, LocationList, IPs, SignIns
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching workload identity flagged for risky sign-in behavior and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering AADServicePrincipalSignInLogs record(s) and pivot on ServicePrincipalName to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting AADServicePrincipalSignInLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
