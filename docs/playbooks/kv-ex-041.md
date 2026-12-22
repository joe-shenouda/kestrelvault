# [KV-EX-041] Endpoint Posting Data to Chat Bot Webhook API

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1567.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
NRT Exfiltration detection for Endpoint Posting Data to Chat Bot Webhook API using DeviceProcessEvents (MITRE ATT&CK T1567.002), correlating Host (DeviceName); Account (AccountName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("curl.exe", "curl", "powershell.exe", "pwsh.exe", "python.exe", "python3")
| where ProcessCommandLine has_any ("discord.com/api/webhooks", "discordapp.com/api/webhooks", "api.telegram.org/bot", "hooks.slack.com/services", "webhook.office.com", "outlook.office.com/webhook")
| where ProcessCommandLine has_any ("POST", "-d ", "--data", "-F ", "Invoke-RestMethod", "Invoke-WebRequest", "upload", "file")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved chat-ops integrations must run from dedicated automation hosts with a documented webhook inventory.

## Analyst Triage Steps
1. Inspect the triggering DeviceProcessEvents record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Quantify data volume, destination domains/IPs, and accessed files or mailboxes to scope potential data loss and identify staging artifacts.

## Containment Steps
1. Block egress destinations or revoke compromised OAuth/sharing tokens, disable affected accounts, and initiate data-breach preservation procedures.
2. Document root cause, preserve supporting DeviceProcessEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
