# [KV-EX-015] Rapid Deletion of Multiple Azure Production Resources

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1485
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Rapid Deletion of Multiple Azure Production Resources. Analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h) and ActivityStatusValue =~ "Success"
| where OperationNameValue has "/DELETE"
| summarize Deletions = count(), Resources = dcount(ResourceId), ResourceGroups = dcount(ResourceGroup) by Caller, CallerIpAddress
| where Deletions >= 5
| project TimeGenerated = now(), Caller, CallerIpAddress, Deletions, Resources, ResourceGroups
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved teardown windows for ephemeral environments must be registered with the cloud platform team.

## Analyst Triage Steps
1. Compare the rapid deletion of multiple azure production resources control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to rapid deletion of multiple azure production resources, then verify logging and alerts remain enabled.
