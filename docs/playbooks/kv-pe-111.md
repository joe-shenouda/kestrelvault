# [KV-PE-111] VM Access Extension Used to Reset Local Admin or Add SSH Key

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1552.004, T1098
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
VM Access Extension Used to Reset Local Admin or Add SSH Key. The rule analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue has_any ("MICROSOFT.COMPUTE/VIRTUALMACHINES/EXTENSIONS/WRITE", "MICROSOFT.COMPUTE/VIRTUALMACHINES/RUNCOMMAND/ACTION")
| where ActivityStatusValue in~ ("Succeeded", "Success", "Accepted")
| where tostring(Properties) has_any ("VMAccessAgent", "VMAccessForLinux", "reset password", "sshPublicKey", "adminPassword", "RunCommand")
| project TimeGenerated, Caller, CallerIpAddress, Resource, ResourceGroup, OperationNameValue, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** VM access resets must be requested through the break-glass helpdesk workflow and tied to an incident or change ticket.

## Analyst Triage Steps
1. Review the vm access extension used to reset local admin or add ssh key network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for vm access extension used to reset local admin or add ssh key.
