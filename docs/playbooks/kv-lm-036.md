# [KV-LM-036] Suspicious Remote Named Pipe Execution Pattern

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1021.002, T1570
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
NRT LateralMovement detection for Suspicious Remote Named Pipe Execution Pattern using DeviceEvents (MITRE ATT&CK T1021.002, T1570), correlating Host (DeviceName); Account (AccountName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceEvents
| where ActionType has_any ("NamedPipeEvent", "NamedPipeCreated", "PipeEvent")
| where tostring(AdditionalFields) has_any ("svcctl", "atsvc", "winreg", "lsarpc", "samr", "epmapper", "PSEXESVC", "\\\\pipe\\")
| project Timestamp, DeviceName, AccountName, ActionType, AdditionalFields, InitiatingProcessFileName, InitiatingProcessCommandLine
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Endpoint management agents using named pipes for inventory or backup require a signed-process exception.

## Analyst Triage Steps
1. Inspect the triggering DeviceEvents record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Trace parent-child process trees and network connections across source and destination hosts to map the lateral path and identify compromised credentials.

## Containment Steps
1. Isolate both source and destination hosts, revoke compromised accounts/Kerberos tickets, and block unauthorized remote administration paths.
2. Document root cause, preserve supporting DeviceEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
