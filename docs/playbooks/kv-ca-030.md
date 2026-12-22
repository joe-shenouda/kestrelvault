# [KV-CA-030] Service Principal Client Secret Brute-Force Attempts

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1110.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Service Principal Client Secret Brute-Force Attempts. The rule analyzes AADServicePrincipalSignInLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AADServicePrincipalSignInLogs`
- **Entity mappings:** Account:FullName -> `ServicePrincipalName`, IP:Address -> `PrimaryIP`

## Detection Query (KQL)
```kql
AADServicePrincipalSignInLogs
| where TimeGenerated > ago(1h)
| where ResultType != "0"
| where ClientCredentialType =~ "clientSecret"
| summarize Failures = count(), IPs = dcount(IPAddress), IPList = make_set(IPAddress, 5) by ServicePrincipalName
| where Failures >= 10
| extend PrimaryIP = tostring(IPList[0])
| project TimeGenerated = now(), ServicePrincipalName, PrimaryIP, Failures, IPs
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching service principal client secret brute-force attempts and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the service principal client secret brute-force attempts alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the service principal client secret brute-force attempts event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to service principal client secret brute-force attempts, then rotate credentials used on the host.
