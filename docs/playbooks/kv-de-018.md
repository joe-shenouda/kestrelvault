# [KV-DE-018] Endpoint Security Sensor Service Stopped or Tampered

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Endpoint Security Sensor Service Stopped or Tampered. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("net.exe", "net1.exe", "sc.exe", "powershell.exe", "pwsh.exe", "cmd.exe")
| where ProcessCommandLine has_any ("stop", "disable", "delete", "Stop-Service", "Set-Service", "sc stop", "sc delete")
| where ProcessCommandLine has_any ("WinDefend", "wdNisSvc", "Sense", "MsMpEng", "CrowdStrike", "csagent", "SentinelAgent", "SplunkForwarder", "Sysmon", "elastic-agent", "xagt")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching endpoint security sensor service stopped or tampered and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the endpoint security sensor service stopped or tampered alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the endpoint security sensor service stopped or tampered event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to endpoint security sensor service stopped or tampered, then rotate credentials used on the host.
