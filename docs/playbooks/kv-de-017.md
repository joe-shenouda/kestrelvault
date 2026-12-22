# [KV-DE-017] macOS Gatekeeper Enforcement Disabled via Spctl

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1553.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
macOS Gatekeeper Enforcement Disabled via Spctl. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName =~ "spctl"
| where ProcessCommandLine has_any ("--master-disable", "--global-disable", "--disable")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** MDM enrollment and approved packaging pipelines may manage Gatekeeper by signed configuration profile.

## Analyst Triage Steps
1. Confirm whether the macos gatekeeper enforcement disabled via spctl change was approved and verify which security control, sensor, or policy was altered.
2. Compare the mapped actor, host, and process lineage with recent administrative activity and audit-pipeline health.

## Containment Steps
1. Restore the tampered protection, logging, or policy setting tied to macos gatekeeper enforcement disabled via spctl and verify enforcement from the management plane.
2. Isolate the responsible host or suspend the actor, preserve volatile evidence, and review the change for wider tampering.
