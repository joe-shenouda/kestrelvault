# [KV-PE-117] Virtual Network Peering Created to Unrecognized Subscription

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Virtual Network Peering Created to Unrecognized Subscription. The rule analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue =~ "MICROSOFT.NETWORK/VIRTUALNETWORKS/VIRTUALNETWORKPEERINGS/WRITE"
| where ActivityStatusValue in~ ("Succeeded", "Success", "Accepted")
| project TimeGenerated, Caller, CallerIpAddress, Resource, ResourceGroup, OperationNameValue, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** VNet peerings to external subscriptions are prohibited unless approved through network architecture and security review.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the virtual network peering created to unrecognized subscription alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the virtual network peering created to unrecognized subscription event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to virtual network peering created to unrecognized subscription, then rotate credentials used on the host.
