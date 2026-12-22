# [KV-DE-043] MSBuild Executing Inline Task From Non-Dev Path

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1127.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
MSBuild Executing Inline Task From Non-Dev Path. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName =~ "msbuild.exe"
| where ProcessCommandLine has_any ("UsingTask", "CodeTaskFactory", "RoslynCodeTaskFactory", "InlineTask", "TaskFactory")
| where ProcessCommandLine has_any ("\\Temp\\", "\\Users\\Public\\", "\\Downloads\\", "\\AppData\\", "/tmp/")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, FolderPath
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Developer build farms should be excluded by hostname or service account and use signed project files.

## Analyst Triage Steps
1. Confirm whether the msbuild executing inline task from non-dev path change was approved and verify which security control, sensor, or policy was altered.
2. Compare the mapped actor, host, and process lineage with recent administrative activity and audit-pipeline health.

## Containment Steps
1. Restore the tampered protection, logging, or policy setting tied to msbuild executing inline task from non-dev path and verify enforcement from the management plane.
2. Isolate the responsible host or suspend the actor, preserve volatile evidence, and review the change for wider tampering.
