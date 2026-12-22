# [KV-LM-025] Single Caller Executing VM RunCommand Across Multiple VMs

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1059
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Single Caller Executing VM RunCommand Across Multiple VMs. Analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h) and ActivityStatusValue =~ "Success"
| where OperationNameValue has_any ("MICROSOFT.COMPUTE/VIRTUALMACHINES/RUNCOMMAND/ACTION", "MICROSOFT.COMPUTE/VIRTUALMACHINES/RUNCOMMANDS/WRITE")
| summarize VMs = dcount(Resource), Operations = count(), VmList = make_set(Resource, 5) by Caller, CallerIpAddress
| where VMs >= 3
| project TimeGenerated = now(), Caller, CallerIpAddress, VMs, Operations, VmList
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Register approved deployment and patch automation callers in kv_approved_automation.

## Analyst Triage Steps
1. Compare the single caller executing vm runcommand across multiple vms control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to single caller executing vm runcommand across multiple vms, then verify logging and alerts remain enabled.
