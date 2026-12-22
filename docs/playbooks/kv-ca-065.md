# [KV-CA-065] Bulk Script Search for Cleartext Passwords in Config Files

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1552.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Near-real-time CredentialAccess detection for Bulk Script Search for Cleartext Passwords in Config Files using DeviceProcessEvents (MITRE ATT&CK T1552.001), correlating Host (DeviceName); Account (AccountName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("powershell.exe", "pwsh.exe", "cmd.exe", "findstr.exe", "grep.exe", "grep", "rg.exe", "awk.exe", "awk")
| where ProcessCommandLine has_any ("password=", "passwd=", "apikey", "api_key", "secret=", "connectionstring", "pwd=", "pass=")
| where ProcessCommandLine has_any ("findstr", "Select-String", "grep", "-r ", "/s ", "Get-ChildItem", "rg ")
| summarize Timestamp = max(Timestamp), Commands = count() by DeviceName, AccountName, FileName
| where Commands >= 3
| project Timestamp, DeviceName, AccountName, FileName, Commands
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching bulk script search for cleartext passwords in config files and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering DeviceProcessEvents record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting DeviceProcessEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
