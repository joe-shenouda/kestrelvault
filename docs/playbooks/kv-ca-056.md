# [KV-CA-056] Anomalous Process Reading Protected User Credential Keys

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1555.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Near-real-time CredentialAccess detection for Anomalous Process Reading Protected User Credential Keys using DeviceFileEvents (MITRE ATT&CK T1555.004), correlating Host (DeviceName); Account (AccountName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceFileEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceFileEvents
| where FolderPath has_any ("\\Microsoft\\Protect\\", "\\Protect\\S-1-5-21-")
| where InitiatingProcessFileName !in~ ("lsass.exe", "svchost.exe", "explorer.exe", "dllhost.exe", "MsMpEng.exe")
| summarize Timestamp = max(Timestamp), FileCount = dcount(FileName), Files = make_set(FileName, 5) by DeviceName, InitiatingProcessAccountName, InitiatingProcessFileName
| where FileCount >= 3
| project Timestamp, DeviceName, AccountName = InitiatingProcessAccountName, InitiatingProcessFileName, FileCount, Files
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude signed backup and EDR agents by binary hash and documented parent process.

## Analyst Triage Steps
1. Inspect the triggering DeviceFileEvents record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting DeviceFileEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
