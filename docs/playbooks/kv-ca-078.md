# [KV-CA-078] Kerberos Ticket Requested Without Pre-Authentication

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1558.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Kerberos Ticket Requested Without Pre-Authentication. The rule analyzes SecurityEvent telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Windows Security Events via AMA
- **Tables:** `SecurityEvent`
- **Entity mappings:** Account:FullName -> `TargetUserName`, IP:Address -> `IpAddress`, Host:HostName -> `Computer`

## Detection Query (KQL)
```kql
SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID == 4768 and Status == "0x0"
| where not(TargetUserName endswith "$")
| where Properties matches regex @"(?i)preauthtype\D{0,4}0\b"
| project TimeGenerated, Computer, TargetUserName, IpAddress, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching kerberos ticket requested without pre-authentication and record every approved exception in change control.

## Analyst Triage Steps
1. Validate the kerberos ticket requested without pre-authentication directory or certificate event against authorized administrative work and change records.
2. Inspect the acting principal, target object, attributes, and related authentication events to confirm scope and intent.

## Containment Steps
1. Remove the unauthorized directory object, permission, or certificate and revoke affected tickets or sessions.
2. Rotate credentials or KRBTGT or CA material if compromise is confirmed, and preserve directory audit evidence.
