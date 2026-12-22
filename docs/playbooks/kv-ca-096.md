# [KV-CA-096] Unauthorized Read of ADFS Distributed Key Manager Container

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1649
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Unauthorized Read of ADFS Distributed Key Manager Container. The rule analyzes SecurityEvent telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Windows Security Events via AMA
- **Tables:** `SecurityEvent`
- **Entity mappings:** Account:FullName -> `SubjectUserName`, Host:HostName -> `Computer`

## Detection Query (KQL)
```kql
SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID == 4662
| where ObjectName has_any ("CryptoPolicy", "DKM", "ADFS") or ObjectType has_any ("msDS-GroupKey", "CryptoPolicy")
| project TimeGenerated, Computer, SubjectUserName, ObjectName, ObjectType, AccessMask, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching unauthorized read of adfs distributed key manager container and record every approved exception in change control.

## Analyst Triage Steps
1. Validate the unauthorized read of adfs distributed key manager container directory or certificate event against authorized administrative work and change records.
2. Inspect the acting principal, target object, attributes, and related authentication events to confirm scope and intent.

## Containment Steps
1. Remove the unauthorized directory object, permission, or certificate and revoke affected tickets or sessions.
2. Rotate credentials or KRBTGT or CA material if compromise is confirmed, and preserve directory audit evidence.
