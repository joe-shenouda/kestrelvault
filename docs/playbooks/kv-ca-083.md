# [KV-CA-083] Kerberos Ticket Observed With Non-Standard Lifetime or Flags

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1558.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Kerberos Ticket Observed With Non-Standard Lifetime or Flags. The rule analyzes SecurityEvent telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Windows Security Events via AMA
- **Tables:** `SecurityEvent`
- **Entity mappings:** Account:FullName -> `TargetUserName`, IP:Address -> `IpAddress`, Host:HostName -> `Computer`

## Detection Query (KQL)
```kql
SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID in (4768, 4769)
| where Properties has_any ("0x40810000", "0x40810010", "0x60a10000")
| project TimeGenerated, Computer, TargetUserName, ServiceName, IpAddress, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching kerberos ticket observed with non-standard lifetime or flags and record every approved exception in change control.

## Analyst Triage Steps
1. Validate the kerberos ticket observed with non-standard lifetime or flags directory or certificate event against authorized administrative work and change records.
2. Inspect the acting principal, target object, attributes, and related authentication events to confirm scope and intent.

## Containment Steps
1. Remove the unauthorized directory object, permission, or certificate and revoke affected tickets or sessions.
2. Rotate credentials or KRBTGT or CA material if compromise is confirmed, and preserve directory audit evidence.
