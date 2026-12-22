# [KV-IA-067] HTML Application Host Fetching Remote Payload

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1218.005
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
HTML Application Host Fetching Remote Payload. The rule analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName =~ "mshta.exe"
| where ProcessCommandLine has_any ("http://", "https://", "javascript:", "vbscript:")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, FolderPath
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching html application host fetching remote payload and record every approved exception in change control.

## Analyst Triage Steps
1. Review the html application host fetching remote payload alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate html application host fetching remote payload and determine scope.

## Containment Steps
1. Contain the affected entity associated with html application host fetching remote payload using the least disruptive control and preserve evidence.
2. Remediate the root cause for html application host fetching remote payload, rotate exposed credentials, and document the validation outcome.
