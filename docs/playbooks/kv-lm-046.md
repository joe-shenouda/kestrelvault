# [KV-LM-046] Remote PowerShell Session Opened to Exchange Server

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1021.006
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled LateralMovement detection for Remote PowerShell Session Opened to Exchange Server using W3CIISLog (MITRE ATT&CK T1021.006), correlating Account (csUserName); IP (cIP); Host (Computer).

## Required Telemetry
- **Connectors:** Windows IIS Logs via AMA
- **Tables:** `W3CIISLog`
- **Entity mappings:** Account:FullName -> `csUserName`, IP:Address -> `cIP`, Host:HostName -> `Computer`

## Detection Query (KQL)
```kql
W3CIISLog
| where TimeGenerated > ago(1h)
| where csUriStem has_any ("/powershell", "/PowerShell", "/wsman")
| where csMethod =~ "POST"
| summarize TimeGenerated = max(TimeGenerated), Sessions = count(), Accounts = dcount(csUserName) by Computer, cIP, csUserName
| where Sessions >= 3
| project TimeGenerated, Computer, cIP, csUserName, Sessions, Accounts
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved Exchange administration hosts and automation accounts should be allow-listed by source IP and account.

## Analyst Triage Steps
1. Inspect the triggering W3CIISLog record(s) and pivot on csUserName, cIP, Computer to validate whether the activity matches an approved change or expected administrative workflow.
2. Trace parent-child process trees and network connections across source and destination hosts to map the lateral path and identify compromised credentials.

## Containment Steps
1. Isolate both source and destination hosts, revoke compromised accounts/Kerberos tickets, and block unauthorized remote administration paths.
2. Document root cause, preserve supporting W3CIISLog evidence for incident response, and add vetted exclusions only after owner sign-off.
