# [KV-CA-076] Anomalous Volume of Kerberos Service Ticket Requests

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1558.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Flags accounts requesting an unusually high number of distinct Kerberos service tickets within 30 minutes.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `IdentityLogonEvents`
- **Entity mappings:** Account:Name -> `AccountName`, Host:HostName -> `DeviceName`

## Detection Query (KQL)
```kql
let ApprovedScanners = _GetWatchlist('kv_approved_automation') | project AccountName = tostring(PrincipalName);
IdentityLogonEvents
| where Timestamp > ago(1h) and Protocol =~ "Kerberos"
| where AccountName !in~ (ApprovedScanners) and not(AccountName endswith "$")
| summarize DistinctTargets = dcount(DestinationDeviceName), TicketCount = count(), SourceIPs = make_set(IPAddress, 5) by AccountName, DeviceName
| where DistinctTargets >= 15 or TicketCount >= 40
| extend SourceIP = tostring(SourceIPs[0])
| project AccountName, DeviceName, SourceIP, DistinctTargets, TicketCount
```

## Tuning & Exclusions
- **Watchlists:** `kv_approved_automation`
- **Guidance:** Add vulnerability scanners and service accounts to kv_approved_automation.

## Analyst Triage Steps
1. Review originating host process tree for ticket enumeration activity.

## Containment Steps
1. Isolate source host and rotate affected service account credentials.
