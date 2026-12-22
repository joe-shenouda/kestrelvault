# [KV-CA-112] Azure Container Registry Admin Credentials Listed by Unusual Caller

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1552.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Azure Container Registry Admin Credentials Listed by Unusual Caller. The rule analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue =~ "MICROSOFT.CONTAINERREGISTRY/REGISTRIES/LISTCREDENTIALS/ACTION"
| where ActivityStatusValue in~ ("Succeeded", "Success", "Accepted")
| project TimeGenerated, Caller, CallerIpAddress, Resource, ResourceGroup, OperationNameValue, ActivityStatusValue
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Registry admin credentials should be disabled; approved emergency callers need a time-bound exception.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the azure container registry admin credentials listed by unusual caller alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the azure container registry admin credentials listed by unusual caller event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to azure container registry admin credentials listed by unusual caller, then rotate credentials used on the host.
