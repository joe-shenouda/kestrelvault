# [KV-LM-038] RDP Logon Using Restricted Admin Mode From Workstation

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1021.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled LateralMovement detection for RDP Logon Using Restricted Admin Mode From Workstation using SecurityEvent (MITRE ATT&CK T1021.001), correlating Account (TargetUserName); IP (IpAddress); Host (Computer).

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
1. Inspect the triggering SecurityEvent record(s) and pivot on TargetUserName, IpAddress, Computer to validate whether the activity matches an approved change or expected administrative workflow.
2. Trace parent-child process trees and network connections across source and destination hosts to map the lateral path and identify compromised credentials.

## Containment Steps
1. Isolate both source and destination hosts, revoke compromised accounts/Kerberos tickets, and block unauthorized remote administration paths.
2. Document root cause, preserve supporting SecurityEvent evidence for incident response, and add vetted exclusions only after owner sign-off.
