# [KV-EX-001] Volume Shadow Copies Deleted via Vssadmin or WMIC

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1490
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Near-real-time detection of commands deleting Windows Volume Shadow Copies prior to ransomware encryption.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where (FileName =~ "vssadmin.exe" and ProcessCommandLine has_any ("delete shadows", "resize shadowstorage"))
   or (FileName =~ "wmic.exe" and ProcessCommandLine has "shadowcopy" and ProcessCommandLine has "delete")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified enterprise backup agents by signed InitiatingProcessFileName.

## Analyst Triage Steps
1. Immediately inspect concurrent file modification spikes and network shares on DeviceName.

## Containment Steps
1. Isolate the endpoint immediately and initiate ransomware incident response.
