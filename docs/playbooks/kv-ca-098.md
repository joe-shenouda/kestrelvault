# [KV-CA-098] NTLM Network Logon Burst Across Hosts Using Stolen Hash

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1550.002, T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled CredentialAccess detection for NTLM Network Logon Burst Across Hosts Using Stolen Hash using SecurityEvent (MITRE ATT&CK T1550.002, T1562.001), correlating Account (TargetUserName); IP (IpAddress).

## Required Telemetry
- **Connectors:** Windows Security Events via AMA
- **Tables:** `SecurityEvent`
- **Entity mappings:** Account:FullName -> `TargetUserName`, IP:Address -> `IpAddress`

## Detection Query (KQL)
```kql
SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID == 4624 and LogonType == 3 and AuthenticationPackageName =~ "NTLM"
| where not(TargetUserName endswith "$")
| summarize TimeGenerated = max(TimeGenerated), Logons = count(), Hosts = dcount(Computer), HostList = make_set(Computer, 5) by TargetUserName, IpAddress
| where Hosts >= 3
| project TimeGenerated, TargetUserName, IpAddress, Logons, Hosts, HostList
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching ntlm network logon burst across hosts using stolen hash and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering SecurityEvent record(s) and pivot on TargetUserName, IpAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting SecurityEvent evidence for incident response, and add vetted exclusions only after owner sign-off.
