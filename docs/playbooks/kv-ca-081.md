# [KV-CA-081] Certificate Template Modified to Allow Enrollee-Supplied Subject

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1649
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Certificate Template Modified to Allow Enrollee-Supplied Subject. The rule analyzes SecurityEvent telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Windows Security Events via AMA
- **Tables:** `SecurityEvent`
- **Entity mappings:** Account:FullName -> `SubjectUserName`, Host:HostName -> `Computer`

## Detection Query (KQL)
```kql
SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID == 5136
| where ObjectType has_any ("pKICertificateTemplate", "certificateTemplate") or ObjectName has_any ("Certificate Templates", "pKICertificateTemplate")
| where Properties has_any ("ENROLLEE_SUPPLIES_SUBJECT", "CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT", "msPKI-Certificate-Name-Flag", "0x00010000")
| project TimeGenerated, Computer, SubjectUserName, ObjectName, ObjectType, OperationType, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Planned ADCS template hardening or migrations must be ticketed with the CA owner before the change window.

## Analyst Triage Steps
1. Validate the certificate template modified to allow enrollee-supplied subject directory or certificate event against authorized administrative work and change records.
2. Inspect the acting principal, target object, attributes, and related authentication events to confirm scope and intent.

## Containment Steps
1. Remove the unauthorized directory object, permission, or certificate and revoke affected tickets or sessions.
2. Rotate credentials or KRBTGT or CA material if compromise is confirmed, and preserve directory audit evidence.
