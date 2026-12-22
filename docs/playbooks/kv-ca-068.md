# [KV-CA-068] Script Invoking Interactive Credential Prompt Outside Admin Tools

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1056.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Script Invoking Interactive Credential Prompt Outside Admin Tools. The rule analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where ProcessCommandLine has_any ("Get-Credential", "PromptForCredential", "CredUIPromptForCredentials", "CredUIPromptForWindowsCredentials")
| where InitiatingProcessFileName !in~ ("services.exe", "svchost.exe", "taskeng.exe")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude signed administrative console add-ins that invoke Get-Credential from a documented automation host.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the script invoking interactive credential prompt outside admin tools alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the script invoking interactive credential prompt outside admin tools event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to script invoking interactive credential prompt outside admin tools, then rotate credentials used on the host.
