# [KV-PE-060] Persistent WMI Event Consumer Registered Outside Management

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1546.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Near-real-time detection of command-line tools creating persistent WMI event filters or consumers.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("powershell.exe", "pwsh.exe", "wmic.exe", "mofcomp.exe")
| where ProcessCommandLine has_any ("__EventFilter", "CommandLineEventConsumer", "ActiveScriptEventConsumer", "__FilterToConsumerBinding")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude sanctioned endpoint management agents by signed InitiatingProcessFolderPath.

## Analyst Triage Steps
1. Query root\subscription on DeviceName to inspect the registered consumer payload.

## Containment Steps
1. Remove the malicious WMI subscription objects and isolate the endpoint.
