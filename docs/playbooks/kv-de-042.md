# [KV-DE-042] Execution of Payload Stored in NTFS Alternate Data Stream

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1564.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Execution of Payload Stored in NTFS Alternate Data Stream. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where ProcessCommandLine matches regex @"(?i)\.[a-z0-9]{2,5}:[a-zA-Z0-9_$.{}-]{3,}"
| where FileName in~ ("powershell.exe", "pwsh.exe", "cmd.exe", "rundll32.exe", "wscript.exe", "cscript.exe", "mshta.exe", "regsvr32.exe", "certutil.exe", "copy.exe", "expand.exe")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved streaming and backup tools that use colon-delimited paths should be allow-listed by signed binary.

## Analyst Triage Steps
1. Confirm whether the execution of payload stored in ntfs alternate data stream change was approved and verify which security control, sensor, or policy was altered.
2. Compare the mapped actor, host, and process lineage with recent administrative activity and audit-pipeline health.

## Containment Steps
1. Restore the tampered protection, logging, or policy setting tied to execution of payload stored in ntfs alternate data stream and verify enforcement from the management plane.
2. Isolate the responsible host or suspend the actor, preserve volatile evidence, and review the change for wider tampering.
