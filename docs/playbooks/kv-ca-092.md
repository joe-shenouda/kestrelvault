# [KV-CA-092] Automated Sweep of SYSVOL Policies for Legacy Credentials

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1552.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled CredentialAccess detection for Automated Sweep of SYSVOL Policies for Legacy Credentials using SecurityEvent (MITRE ATT&CK T1552.001), correlating Account (SubjectUserName); IP (IpAddress).

## Required Telemetry
- **Connectors:** Windows Security Events via AMA
- **Tables:** `SecurityEvent`
- **Entity mappings:** Account:FullName -> `SubjectUserName`, IP:Address -> `IpAddress`

## Detection Query (KQL)
```kql
SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID == 5145
| where ShareName has "SYSVOL"
| where RelativeTargetName has_any ("Groups.xml", "Services.xml", "ScheduledTasks.xml", "Registry.xml", "cpassword")
| summarize TimeGenerated = max(TimeGenerated), Reads = count(), Files = dcount(RelativeTargetName), FileList = make_set(RelativeTargetName, 5) by SubjectUserName, IpAddress
| where Reads >= 3
| project TimeGenerated, SubjectUserName, IpAddress, Reads, Files, FileList
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Domain controllers replicating SYSVOL need a machine-account exception documented by the AD team.

## Analyst Triage Steps
1. Inspect the triggering SecurityEvent record(s) and pivot on SubjectUserName, IpAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting SecurityEvent evidence for incident response, and add vetted exclusions only after owner sign-off.
