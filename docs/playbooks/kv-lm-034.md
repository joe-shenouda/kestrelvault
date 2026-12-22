# [KV-LM-034] Unapproved VNC Connection Between Internal Endpoints

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1562.001, T1021.005
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Unapproved VNC Connection Between Internal Endpoints. Analyzes DeviceNetworkEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceNetworkEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`, IP:Address -> `RemoteIP`

## Detection Query (KQL)
```kql
DeviceNetworkEvents
| where ActionType =~ "ConnectionSuccess"
| where RemotePort in (5900, 5901, 5902, 5800) or LocalPort in (5900, 5901, 5902)
| where InitiatingProcessFileName has_any ("vnc", "VNC", "tvn", "winvnc")
| project Timestamp, DeviceName, AccountName = InitiatingProcessAccountName, InitiatingProcessFileName, RemoteIP, RemotePort, LocalPort, ActionType
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Sanctioned IT support VNC sessions must originate from an approved management host and use a named account.

## Analyst Triage Steps
1. Confirm whether the unapproved vnc connection between internal endpoints change was approved and verify which security control, sensor, or policy was altered.
2. Compare the mapped actor, host, and process lineage with recent administrative activity and audit-pipeline health.

## Containment Steps
1. Restore the tampered protection, logging, or policy setting tied to unapproved vnc connection between internal endpoints and verify enforcement from the management plane.
2. Isolate the responsible host or suspend the actor, preserve volatile evidence, and review the change for wider tampering.
