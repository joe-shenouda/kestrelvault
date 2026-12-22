# [KV-LM-046] Remote PowerShell Session Opened to Exchange Server

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1021.006
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Remote PowerShell Session Opened to Exchange Server. Analyzes W3CIISLog telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
| summarize Sessions = count(), Accounts = dcount(csUserName) by Computer, cIP, csUserName
| where Sessions >= 3
| project TimeGenerated = now(), Computer, cIP, csUserName, Sessions, Accounts
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved Exchange administration hosts and automation accounts should be allow-listed by source IP and account.

## Analyst Triage Steps
1. Compare the remote powershell session opened to exchange server change with approved mailbox, Teams, or workflow administration for the mapped user.
2. Inspect the affected mailbox rules, delegation, connectors, and sharing settings to identify what was added or changed.

## Containment Steps
1. Revert the unauthorized mailbox, transport, or workflow configuration and preserve the audit record.
2. Revoke sessions and reset credentials for the mailbox owner if the change was unauthorized, then monitor for re-creation.
