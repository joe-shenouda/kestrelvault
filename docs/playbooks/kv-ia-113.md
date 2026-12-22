# [KV-IA-113] Unexpected Script File Written to Web Application Root

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1190
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Unexpected Script File Written to Web Application Root. The rule analyzes DeviceFileEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceFileEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:FullName -> `InitiatingProcessAccountName`

## Detection Query (KQL)
```kql
DeviceFileEvents
| where TimeGenerated > ago(1h)
| where ActionType =~ "FileCreated"
| where FileName matches regex @"(?i)\.(aspx|ashx|asmx|php|jsp|ps1|cer|cdx)$"
| where FolderPath has_any ("\\inetpub\\wwwroot\\", "\\FrontEnd\\HttpProxy\\", "\\ClientAccess\\owa\\", "\\ExchangeFrontEnd\\")
| project TimeGenerated, DeviceName, InitiatingProcessAccountName, FileName, FolderPath, InitiatingProcessFileName, SHA256
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching unexpected script file written to web application root and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the unexpected script file written to web application root alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the unexpected script file written to web application root event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to unexpected script file written to web application root, then rotate credentials used on the host.
