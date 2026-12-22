# [KV-CA-105] Bulk Retrieval of App Service Application Settings and Secrets

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1552.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Bulk Retrieval of App Service Application Settings and Secrets. The rule analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue has_any ("MICROSOFT.WEB/SITES/CONFIG/LIST/ACTION", "MICROSOFT.WEB/SITES/CONFIG/LISTAZUREDEFAULTS/ACTION", "MICROSOFT.WEB/SITES/PUBLISHXML/LIST/ACTION", "MICROSOFT.WEB/SITES/FUNCTIONS/LISTSECRETS/ACTION")
| where ActivityStatusValue in~ ("Succeeded", "Success", "Accepted")
| summarize SecretListings = count(), Apps = dcount(Resource), AppList = make_set(Resource, 5) by Caller, CallerIpAddress
| where SecretListings >= 2
| project TimeGenerated = now(), Caller, CallerIpAddress, SecretListings, Apps, AppList
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved deployment pipelines that read app settings should use managed identities and documented automation accounts.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the bulk retrieval of app service application settings and secrets alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the bulk retrieval of app service application settings and secrets event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to bulk retrieval of app service application settings and secrets, then rotate credentials used on the host.
