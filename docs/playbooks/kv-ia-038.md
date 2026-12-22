# [KV-IA-038] Workload Identity Flagged for Risky Sign-In Behavior

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Workload Identity Flagged for Risky Sign-In Behavior. The rule analyzes AADServicePrincipalSignInLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AADServicePrincipalSignInLogs`
- **Entity mappings:** Account:FullName -> `ServicePrincipalName`

## Detection Query (KQL)
```kql
AADServicePrincipalSignInLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| summarize Locations = dcount(Location), LocationList = make_set(Location, 5), IPs = dcount(IPAddress), SignIns = count() by ServicePrincipalName
| where Locations >= 2 and IPs >= 2
| project TimeGenerated = now(), ServicePrincipalName, Locations, LocationList, IPs, SignIns
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching workload identity flagged for risky sign-in behavior and record every approved exception in change control.

## Analyst Triage Steps
1. Verify with the account owner whether the workload identity flagged for risky sign-in behavior activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to workload identity flagged for risky sign-in behavior.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with workload identity flagged for risky sign-in behavior, and block confirmed malicious infrastructure.
