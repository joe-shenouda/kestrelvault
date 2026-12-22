# [KV-CA-024] Azure Management Token Replayed From Non-Corporate IP

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1550.001, T1528
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Azure Management Token Replayed From Non-Corporate IP. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** Account:FullName -> `UserPrincipalName`, IP:Address -> `PrimaryIP`

## Detection Query (KQL)
```kql
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| where AppDisplayName has_any ("Azure Portal", "Microsoft Azure Management")
| where isnotempty(OriginalRequestId)
| summarize ASNs = dcount(tostring(AutonomousSystemNumber)), IPs = dcount(IPAddress), IPList = make_set(IPAddress, 5), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated) by UserPrincipalName, OriginalRequestId
| where ASNs >= 2 and IPs >= 2
| extend PrimaryIP = tostring(IPList[0])
| project UserPrincipalName, OriginalRequestId, PrimaryIP, ASNs, IPs, FirstSeen, LastSeen
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching azure management token replayed from non-corporate ip and record every approved exception in change control.

## Analyst Triage Steps
1. Compare the azure management token replayed from non-corporate ip control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to azure management token replayed from non-corporate ip, then verify logging and alerts remain enabled.
