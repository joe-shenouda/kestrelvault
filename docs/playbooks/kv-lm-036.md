# [KV-LM-036] Suspicious Remote Named Pipe Execution Pattern

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1021.002, T1570
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Suspicious Remote Named Pipe Execution Pattern. Analyzes DeviceEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
1. Review the suspicious remote named pipe execution pattern alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate suspicious remote named pipe execution pattern and determine scope.

## Containment Steps
1. Contain the affected entity associated with suspicious remote named pipe execution pattern using the least disruptive control and preserve evidence.
2. Remediate the root cause for suspicious remote named pipe execution pattern, rotate exposed credentials, and document the validation outcome.
