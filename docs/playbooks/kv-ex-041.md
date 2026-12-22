# [KV-EX-041] Endpoint Posting Data to Chat Bot Webhook API

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1567.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Endpoint Posting Data to Chat Bot Webhook API. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
1. Collect the process tree, command line, and signed parent for the endpoint posting data to chat bot webhook api alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the endpoint posting data to chat bot webhook api event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to endpoint posting data to chat bot webhook api, then rotate credentials used on the host.
