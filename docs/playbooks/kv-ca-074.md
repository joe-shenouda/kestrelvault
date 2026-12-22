# [KV-CA-074] Suspicious Script Continuously Polling System Clipboard

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1115
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Suspicious Script Continuously Polling System Clipboard. The rule analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("powershell.exe", "pwsh.exe", "cmd.exe")
| where ProcessCommandLine has_any ("Get-Clipboard", "clip.exe", "xclip", "xsel", "Windows.Forms.Clipboard")
| summarize Polls = count(), Commands = make_set(ProcessCommandLine, 3) by DeviceName, AccountName
| where Polls >= 3
| project Timestamp = now(), DeviceName, AccountName, Polls, Commands
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching suspicious script continuously polling system clipboard and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the suspicious script continuously polling system clipboard alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the suspicious script continuously polling system clipboard event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to suspicious script continuously polling system clipboard, then rotate credentials used on the host.
