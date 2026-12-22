# [KV-IA-033] Service Principal Authenticating to Unusual Target Resource

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Service Principal Authenticating to Unusual Target Resource. The rule analyzes AADServicePrincipalSignInLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
1. Collect the process tree, command line, and signed parent for the service principal authenticating to unusual target resource alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the service principal authenticating to unusual target resource event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to service principal authenticating to unusual target resource, then rotate credentials used on the host.
