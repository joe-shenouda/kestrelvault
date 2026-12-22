# [KV-CA-044] Repeated Failed Logins Against Privileged SQL Accounts

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1110.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled CredentialAccess detection for Repeated Failed Logins Against Privileged SQL Accounts using SQLSecurityAuditEvents (MITRE ATT&CK T1110.001), correlating IP (ClientIp); Account (ServerPrincipalName).

## Required Telemetry
- **Connectors:** Azure SQL
- **Tables:** `SQLSecurityAuditEvents`
- **Entity mappings:** IP:Address -> `ClientIp`, Account:FullName -> `ServerPrincipalName`

## Detection Query (KQL)
```kql
SQLSecurityAuditEvents
| where TimeGenerated > ago(1h)
| where Succeeded == false and ServerPrincipalName =~ "sa"
| summarize TimeGenerated = max(TimeGenerated), Failures = count(), Databases = dcount(DatabaseName) by ClientIp, ServerPrincipalName
| where Failures >= 5
| project TimeGenerated, ClientIp, ServerPrincipalName, Failures, Databases
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching repeated failed logins against privileged sql accounts and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering SQLSecurityAuditEvents record(s) and pivot on ClientIp, ServerPrincipalName to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting SQLSecurityAuditEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
