# [KV-PE-096] Azure Arc Run Command or Script Extension Executed on Server

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1059
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Azure Arc Run Command or Script Extension Executed on Server. The rule analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue has_any ("MICROSOFT.HYBRIDCOMPUTE/MACHINES/RUNCOMMAND/ACTION", "MICROSOFT.HYBRIDCOMPUTE/MACHINES/EXTENSIONS/WRITE")
| where ActivityStatusValue in~ ("Succeeded", "Success", "Accepted")
| project TimeGenerated, Caller, CallerIpAddress, Resource, ResourceGroup, OperationNameValue, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Arc Run Command and script extensions are restricted to the documented management pipeline and approved maintenance windows.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the azure arc run command or script extension executed on server alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the azure arc run command or script extension executed on server event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to azure arc run command or script extension executed on server, then rotate credentials used on the host.
