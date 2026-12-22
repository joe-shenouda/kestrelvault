# [KV-DE-020] WMIC Executing Remote XSL Script Payload

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1220, T1047
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
WMIC Executing Remote XSL Script Payload. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName =~ "wmic.exe"
| where ProcessCommandLine has "/format:" and ProcessCommandLine has_any ("http://", "https://", "\\\\", "xsl", "XSL")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching wmic executing remote xsl script payload and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the wmic executing remote xsl script payload alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the wmic executing remote xsl script payload event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to wmic executing remote xsl script payload, then rotate credentials used on the host.
