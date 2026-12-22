# [KV-CA-119] Bulk Enumeration of Azure Logic App Trigger Secrets

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1552.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled CredentialAccess detection for Bulk Enumeration of Azure Logic App Trigger Secrets using AzureActivity (MITRE ATT&CK T1552.001), correlating Account (Caller); IP (CallerIpAddress).

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue has_any ("MICROSOFT.LOGIC/WORKFLOWS/TRIGGERS/LISTCALLBACKURL/ACTION", "MICROSOFT.LOGIC/WORKFLOWS/LISTCALLBACKURL/ACTION")
| where ActivityStatusValue in~ ("Succeeded", "Success", "Accepted")
| summarize TimeGenerated = max(TimeGenerated), Listings = count(), Workflows = dcount(Resource), WorkflowList = make_set(Resource, 5) by Caller, CallerIpAddress
| where Listings >= 3
| project TimeGenerated, Caller, CallerIpAddress, Listings, Workflows, WorkflowList
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching bulk enumeration of azure logic app trigger secrets and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering AzureActivity record(s) and pivot on Caller, CallerIpAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting AzureActivity evidence for incident response, and add vetted exclusions only after owner sign-off.
