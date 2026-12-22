# [KV-CA-105] Bulk Retrieval of App Service Application Settings and Secrets

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1552.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled CredentialAccess detection for Bulk Retrieval of App Service Application Settings and Secrets using AzureActivity (MITRE ATT&CK T1552.001), correlating Account (Caller); IP (CallerIpAddress).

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
| summarize TimeGenerated = max(TimeGenerated), SecretListings = count(), Apps = dcount(Resource), AppList = make_set(Resource, 5) by Caller, CallerIpAddress
| where SecretListings >= 2
| project TimeGenerated, Caller, CallerIpAddress, SecretListings, Apps, AppList
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved deployment pipelines that read app settings should use managed identities and documented automation accounts.

## Analyst Triage Steps
1. Inspect the triggering AzureActivity record(s) and pivot on Caller, CallerIpAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting AzureActivity evidence for incident response, and add vetted exclusions only after owner sign-off.
