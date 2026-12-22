# [KV-IA-077] Execution of Remote Payload Over WebDAV Mount

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1105
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Execution of Remote Payload Over WebDAV Mount. The rule analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "explorer.exe")
| where ProcessCommandLine has_any ("\\DavWWWRoot\\", "webdav", "http://", "https://", "\\\\")
| where ProcessCommandLine has_any ("http://", "https://", "\\DavWWWRoot\\")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, FolderPath
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching execution of remote payload over webdav mount and record every approved exception in change control.

## Analyst Triage Steps
1. Review the execution of remote payload over webdav mount alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate execution of remote payload over webdav mount and determine scope.

## Containment Steps
1. Contain the affected entity associated with execution of remote payload over webdav mount using the least disruptive control and preserve evidence.
2. Remediate the root cause for execution of remote payload over webdav mount, rotate exposed credentials, and document the validation outcome.
