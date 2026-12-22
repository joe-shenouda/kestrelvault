# [KV-CA-060] Non-SSH Process Bulk Reading User Private Key Files

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1552.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Near-real-time CredentialAccess detection for Non-SSH Process Bulk Reading User Private Key Files using DeviceFileEvents (MITRE ATT&CK T1552.004), correlating Host (DeviceName); Account (AccountName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceFileEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceFileEvents
| where FolderPath has_any ("\\.ssh\\", "/.ssh/")
| where FileName in~ ("id_rsa", "id_ed25519", "id_ecdsa", "id_dsa")
| where not(FileName endswith ".pub")
| where InitiatingProcessFileName !in~ ("ssh.exe", "sshd", "ssh-agent", "git.exe", "code.exe", "scp.exe")
| summarize Timestamp = max(Timestamp), Files = dcount(FileName), FileList = make_set(FileName, 5) by DeviceName, InitiatingProcessAccountName, InitiatingProcessFileName
| where Files >= 2
| project Timestamp, DeviceName, AccountName = InitiatingProcessAccountName, InitiatingProcessFileName, Files, FileList
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching non-ssh process bulk reading user private key files and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering DeviceFileEvents record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting DeviceFileEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
