# [KV-CA-100] Unplanned Modification or Replication Access on KRBTGT Account

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1558.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Scheduled CredentialAccess detection for Unplanned Modification or Replication Access on KRBTGT Account using SecurityEvent (MITRE ATT&CK T1558.001), correlating Account (SubjectUserName); Host (Computer).

## Required Telemetry
- **Connectors:** Windows Security Events via AMA
- **Tables:** `SecurityEvent`
- **Entity mappings:** Account:FullName -> `SubjectUserName`, Host:HostName -> `Computer`

## Detection Query (KQL)
```kql
SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID in (4662, 4738, 5136)
| where ObjectName has "krbtgt" or TargetUserName =~ "krbtgt"
| project TimeGenerated, Computer, EventID, SubjectUserName, TargetUserName, ObjectName, ObjectType, OperationType, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching unplanned modification or replication access on krbtgt account and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering SecurityEvent record(s) and pivot on SubjectUserName, Computer to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting SecurityEvent evidence for incident response, and add vetted exclusions only after owner sign-off.
