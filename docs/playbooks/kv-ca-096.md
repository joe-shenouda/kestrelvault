# [KV-CA-096] Unauthorized Read of ADFS Distributed Key Manager Container

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1649
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled CredentialAccess detection for Unauthorized Read of ADFS Distributed Key Manager Container using SecurityEvent (MITRE ATT&CK T1649), correlating Account (SubjectUserName); Host (Computer).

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
1. Inspect the triggering SecurityEvent record(s) and pivot on SubjectUserName, Computer to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting SecurityEvent evidence for incident response, and add vetted exclusions only after owner sign-off.
