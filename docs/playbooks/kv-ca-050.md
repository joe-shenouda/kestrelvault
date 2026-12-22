# [KV-CA-050] High-Frequency HTTP 401 Failures Against Cloud Management API

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1110.001, T1098.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled CredentialAccess detection for High-Frequency HTTP 401 Failures Against Cloud Management API using ApiManagementGatewayLogs (MITRE ATT&CK T1110.001, T1098.003), correlating IP (CallerIpAddress).

## Required Telemetry
- **Connectors:** Azure API Management
- **Tables:** `ApiManagementGatewayLogs`
- **Entity mappings:** IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
ApiManagementGatewayLogs
| where TimeGenerated > ago(1h)
| where ResponseCode == 401
| summarize TimeGenerated = max(TimeGenerated), Failures = count(), Operations = dcount(OperationName), Subscriptions = dcount(tostring(ApimSubscriptionId)), Urls = dcount(Url) by CallerIpAddress
| where Failures >= 25
| project TimeGenerated, CallerIpAddress, Failures, Operations, Subscriptions, Urls
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching high-frequency http 401 failures against cloud management api and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering ApiManagementGatewayLogs record(s) and pivot on CallerIpAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting ApiManagementGatewayLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
