# [KV-CA-089] Domain Controller Machine Account Initiating Outbound SMB Auth

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1557.001, T1021.002, T1570
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled CredentialAccess detection for Domain Controller Machine Account Initiating Outbound SMB Auth using SecurityEvent (MITRE ATT&CK T1557.001, T1021.002, T1570), correlating Account (TargetUserName); IP (IpAddress).

## Required Telemetry
- **Connectors:** Windows Security Events via AMA
- **Tables:** `SecurityEvent`
- **Entity mappings:** Account:FullName -> `TargetUserName`, IP:Address -> `IpAddress`

## Detection Query (KQL)
```kql
SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID == 4624 and LogonType == 3
| where TargetUserName endswith "$"
| where AuthenticationPackageName =~ "NTLM" or AuthenticationPackageName =~ "Kerberos"
| summarize TimeGenerated = max(TimeGenerated), Authentications = count(), Targets = dcount(Computer), TargetList = make_set(Computer, 5) by TargetUserName, IpAddress
| where Targets >= 3
| project TimeGenerated, TargetUserName, IpAddress, Authentications, Targets, TargetList
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching domain controller machine account initiating outbound smb auth and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering SecurityEvent record(s) and pivot on TargetUserName, IpAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting SecurityEvent evidence for incident response, and add vetted exclusions only after owner sign-off.
