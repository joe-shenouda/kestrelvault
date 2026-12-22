# [KV-DE-001] Microsoft Defender Real-Time Monitoring Disabled

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Near-real-time detection of PowerShell commands disabling Microsoft Defender real-time protection.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where ProcessCommandLine has "Set-MpPreference" and ProcessCommandLine has_any ("DisableRealtimeMonitoring", "DisableBehaviorMonitoring", "DisableIOAVProtection")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Ensure Tamper Protection is enabled; exclude only signed troubleshooting scripts.

## Analyst Triage Steps
1. Verify whether Tamper Protection blocked the change and inspect parent process lineage.

## Containment Steps
1. Isolate the endpoint and re-enable Defender real-time monitoring.
