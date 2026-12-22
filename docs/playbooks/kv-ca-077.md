# [KV-CA-077] Legacy RC4 Encryption Requested for Privileged Service Tickets

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1558.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Legacy RC4 Encryption Requested for Privileged Service Tickets. The rule analyzes SecurityEvent telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Windows Security Events via AMA
- **Tables:** `SecurityEvent`
- **Entity mappings:** Account:FullName -> `TargetUserName`, IP:Address -> `IpAddress`, Host:HostName -> `Computer`

## Detection Query (KQL)
```kql
SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID == 4769 and Status == "0x0"
| where ServiceName has_any ("krbtgt", "MSSQLSvc", "LDAP", "HTTP", "CIFS")
| where Properties has_any ("0x17", "RC4", "rc4")
| project TimeGenerated, Computer, TargetUserName, ServiceName, IpAddress, Status, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching legacy rc4 encryption requested for privileged service tickets and record every approved exception in change control.

## Analyst Triage Steps
1. Validate the legacy rc4 encryption requested for privileged service tickets directory or certificate event against authorized administrative work and change records.
2. Inspect the acting principal, target object, attributes, and related authentication events to confirm scope and intent.

## Containment Steps
1. Remove the unauthorized directory object, permission, or certificate and revoke affected tickets or sessions.
2. Rotate credentials or KRBTGT or CA material if compromise is confirmed, and preserve directory audit evidence.
