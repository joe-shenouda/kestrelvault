# [KV-LM-045] Build Agent Executing Commands Against Internal Network

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1562.001, T1021.007
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Build Agent Executing Commands Against Internal Network. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where Timestamp > ago(1h)
| where InitiatingProcessFileName in~ ("Runner.Worker.exe", "Agent.Listener.exe", "VsoAgent.exe", "TfsAgent.exe", "java.exe")
| where FileName in~ ("cmd.exe", "powershell.exe", "psexec.exe", "winrs.exe", "ssh.exe", "curl.exe", "nmap.exe")
| where ProcessCommandLine has_any ("\\\\", "10.", "172.", "192.168.", "ssh ", "psexec", "nmap", "http://", "https://")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Build agents are restricted to deployment targets; approved network segments and commands need pipeline-owner sign-off.

## Analyst Triage Steps
1. Review the build agent executing commands against internal network network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for build agent executing commands against internal network.
