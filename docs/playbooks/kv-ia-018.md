# [KV-IA-018] Non-Interactive Service Account Performing Interactive Login

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Non-Interactive Service Account Performing Interactive Login. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `IPAddress`

## Detection Query (KQL)
```kql
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| where IsInteractive == true
| where UserPrincipalName matches regex @"^(?i)(svc|sa|service)[-_.]"
| project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName, AutonomousSystemNumber, Location, ClientAppUsed
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approve documented interactive service-account mailboxes through a naming exception reviewed by identity owners.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the non-interactive service account performing interactive login alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the non-interactive service account performing interactive login event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to non-interactive service account performing interactive login, then rotate credentials used on the host.
