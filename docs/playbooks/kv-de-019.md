# [KV-DE-019] UAC Bypass Attempt via Auto-Elevated Utility

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1548.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
UAC Bypass Attempt via Auto-Elevated Utility. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("fodhelper.exe", "computerdefaults.exe", "sdclt.exe", "eventvwr.exe", "slui.exe", "wsreset.exe", "cmstp.exe", "msconfig.exe")
| where InitiatingProcessFileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "chrome.exe", "msedge.exe", "firefox.exe", "winword.exe", "excel.exe")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching uac bypass attempt via auto-elevated utility and record every approved exception in change control.

## Analyst Triage Steps
1. Confirm whether the uac bypass attempt via auto-elevated utility change was approved and verify which security control, sensor, or policy was altered.
2. Compare the mapped actor, host, and process lineage with recent administrative activity and audit-pipeline health.

## Containment Steps
1. Restore the tampered protection, logging, or policy setting tied to uac bypass attempt via auto-elevated utility and verify enforcement from the management plane.
2. Isolate the responsible host or suspend the actor, preserve volatile evidence, and review the change for wider tampering.
