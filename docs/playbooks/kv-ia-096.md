# [KV-IA-096] Silent Installation of Remote Support MSI From Temp Path

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1218.007, T1219
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Silent Installation of Remote Support MSI From Temp Path. The rule analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName =~ "msiexec.exe"
| where ProcessCommandLine has_any ("/q", "/qn", "/quiet")
| where ProcessCommandLine has_any ("\\Temp\\", "\\Downloads\\", "\\Users\\Public\\")
| where ProcessCommandLine has_any ("AnyDesk", "ScreenConnect", "Atera", "RustDesk", "Splashtop", "TeamViewer", "TacticalRMM", "Zoho")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Allow approved RMM deployments only when launched by the signed software-deployment service account.

## Analyst Triage Steps
1. Review the silent installation of remote support msi from temp path network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for silent installation of remote support msi from temp path.
