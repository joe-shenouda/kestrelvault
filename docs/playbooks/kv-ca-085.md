# [KV-CA-085] Single Principal Reading Bulk LAPS Local Administrator Passwords

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1552
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled CredentialAccess detection for Single Principal Reading Bulk LAPS Local Administrator Passwords using SecurityEvent (MITRE ATT&CK T1552), correlating Account (SubjectUserName).

## Required Telemetry
- **Connectors:** Windows Security Events via AMA
- **Tables:** `SecurityEvent`
- **Entity mappings:** Account:FullName -> `SubjectUserName`

## Detection Query (KQL)
```kql
SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID == 4662
| where Properties has_any ("ms-Mcs-AdmPwd", "msLAPS-Password", "msLAPS-EncryptedPassword")
| summarize TimeGenerated = max(TimeGenerated), Reads = count(), Targets = dcount(ObjectName), TargetList = make_set(ObjectName, 5) by SubjectUserName
| where Targets >= 3
| project TimeGenerated, SubjectUserName, Reads, Targets, TargetList
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved LAPS management tools must be identified by service account and scoped to their managed OU.

## Analyst Triage Steps
1. Inspect the triggering SecurityEvent record(s) and pivot on SubjectUserName to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting SecurityEvent evidence for incident response, and add vetted exclusions only after owner sign-off.
