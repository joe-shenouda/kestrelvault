# [KV-LM-038] RDP Logon Using Restricted Admin Mode From Workstation

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1021.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
RDP Logon Using Restricted Admin Mode From Workstation. Analyzes SecurityEvent telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Windows Security Events via AMA
- **Tables:** `SecurityEvent`
- **Entity mappings:** Account:FullName -> `TargetUserName`, IP:Address -> `IpAddress`, Host:HostName -> `Computer`

## Detection Query (KQL)
```kql
SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID == 4624 and LogonType == 10
| where RestrictedAdminMode has_any ("1", "true", "True", "Yes", "yes")
| project TimeGenerated, Computer, TargetUserName, IpAddress, Workstation, LogonType, RestrictedAdminMode
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Restricted Admin is disabled by policy unless a break-glass exception is approved for a specific jump host.

## Analyst Triage Steps
1. Review the rdp logon using restricted admin mode from workstation network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for rdp logon using restricted admin mode from workstation.
