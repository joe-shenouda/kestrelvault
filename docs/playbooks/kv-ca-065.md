# [KV-CA-065] Bulk Script Search for Cleartext Passwords in Config Files

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1552.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Bulk Script Search for Cleartext Passwords in Config Files. The rule analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("powershell.exe", "pwsh.exe", "cmd.exe", "findstr.exe", "grep.exe", "grep", "rg.exe", "awk.exe", "awk")
| where ProcessCommandLine has_any ("password=", "passwd=", "apikey", "api_key", "secret=", "connectionstring", "pwd=", "pass=")
| where ProcessCommandLine has_any ("findstr", "Select-String", "grep", "-r ", "/s ", "Get-ChildItem", "rg ")
| summarize Commands = count() by DeviceName, AccountName, FileName
| where Commands >= 3
| project Timestamp = now(), DeviceName, AccountName, FileName, Commands
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching bulk script search for cleartext passwords in config files and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the bulk script search for cleartext passwords in config files alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the bulk script search for cleartext passwords in config files event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to bulk script search for cleartext passwords in config files, then rotate credentials used on the host.
