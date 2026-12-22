# [KV-EX-030] Linux Shred or DD Invoked on Critical System Volumes

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1485
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Linux Shred or DD Invoked on Critical System Volumes. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("shred", "shred.exe", "dd", "wipe", "srm")
| where ProcessCommandLine has_any ("/dev/sd", "/dev/nvme", "/dev/vd", "/boot", "/etc", "/var/lib", "/home", "/mnt", "/data")
| where ProcessCommandLine has_any ("shred", "dd if=", "wipe", "of=/dev/")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved disk retirement and lab resets must run from dedicated build systems without production data mounts.

## Analyst Triage Steps
1. Review the linux shred or dd invoked on critical system volumes alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate linux shred or dd invoked on critical system volumes and determine scope.

## Containment Steps
1. Contain the affected entity associated with linux shred or dd invoked on critical system volumes using the least disruptive control and preserve evidence.
2. Remediate the root cause for linux shred or dd invoked on critical system volumes, rotate exposed credentials, and document the validation outcome.
