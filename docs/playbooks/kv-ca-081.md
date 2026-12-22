# [KV-CA-081] Certificate Template Modified to Allow Enrollee-Supplied Subject

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1649
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Scheduled CredentialAccess detection for Certificate Template Modified to Allow Enrollee-Supplied Subject using SecurityEvent (MITRE ATT&CK T1649), correlating Account (SubjectUserName); Host (Computer).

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
1. Inspect the triggering SecurityEvent record(s) and pivot on SubjectUserName, Computer to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting SecurityEvent evidence for incident response, and add vetted exclusions only after owner sign-off.
