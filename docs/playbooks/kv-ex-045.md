# [KV-EX-045] Multiple Virtual Machines Force-Stopped via PowerShell

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1489
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
NRT Exfiltration detection for Multiple Virtual Machines Force-Stopped via PowerShell using DeviceProcessEvents (MITRE ATT&CK T1489), correlating Host (DeviceName); Account (AccountName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where ProcessCommandLine has_any ("Stop-AzVM", "Stop-AzureRmVM", "Stop-VM") and ProcessCommandLine has "-Force"
| summarize Timestamp = max(Timestamp), Commands = count() by DeviceName, AccountName
| where Commands >= 3
| project Timestamp, DeviceName, AccountName, Commands
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved lab teardown scripts must run under a dedicated service account and be scoped to non-production subscriptions.

## Analyst Triage Steps
1. Inspect the triggering DeviceProcessEvents record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Quantify data volume, destination domains/IPs, and accessed files or mailboxes to scope potential data loss and identify staging artifacts.

## Containment Steps
1. Block egress destinations or revoke compromised OAuth/sharing tokens, disable affected accounts, and initiate data-breach preservation procedures.
2. Document root cause, preserve supporting DeviceProcessEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
