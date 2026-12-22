# [KV-DE-045] CMSTP Executing Suspicious INF Profile Payload

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1218.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
CMSTP Executing Suspicious INF Profile Payload. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName =~ "cmstp.exe"
| where ProcessCommandLine has_any ("/s", "/au", "/ni")
| where ProcessCommandLine has_any (".inf", "\\Temp\\", "\\Users\\", "\\Downloads\\", "http://", "https://")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching cmstp executing suspicious inf profile payload and record every approved exception in change control.

## Analyst Triage Steps
1. Confirm whether the cmstp executing suspicious inf profile payload change was approved and verify which security control, sensor, or policy was altered.
2. Compare the mapped actor, host, and process lineage with recent administrative activity and audit-pipeline health.

## Containment Steps
1. Restore the tampered protection, logging, or policy setting tied to cmstp executing suspicious inf profile payload and verify enforcement from the management plane.
2. Isolate the responsible host or suspend the actor, preserve volatile evidence, and review the change for wider tampering.
