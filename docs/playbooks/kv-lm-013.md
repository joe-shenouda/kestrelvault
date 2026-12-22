# [KV-LM-013] WMI Provider Host Spawning Encoded Command Output

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1059.001, T1027, T1047
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
NRT LateralMovement detection for WMI Provider Host Spawning Encoded Command Output using DeviceProcessEvents (MITRE ATT&CK T1059.001, T1027, T1047), correlating Host (DeviceName); Account (AccountName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where InitiatingProcessFileName =~ "WmiPrvSE.exe"
| where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "mshta.exe", "rundll32.exe")
| where ProcessCommandLine has_any ("-enc", "EncodedCommand", "/Q", "/c", "2>&1", "FromBase64String", "cmd.exe /Q")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved WMI inventory scripts must be signed and run from the configuration-management service account.

## Analyst Triage Steps
1. Inspect the triggering DeviceProcessEvents record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Trace parent-child process trees and network connections across source and destination hosts to map the lateral path and identify compromised credentials.

## Containment Steps
1. Isolate both source and destination hosts, revoke compromised accounts/Kerberos tickets, and block unauthorized remote administration paths.
2. Document root cause, preserve supporting DeviceProcessEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
