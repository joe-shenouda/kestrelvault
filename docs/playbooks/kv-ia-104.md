# [KV-IA-104] Azure SQL Firewall Brute-Force Followed by Successful Logon

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1110.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled InitialAccess detection for Azure SQL Firewall Brute-Force Followed by Successful Logon using SQLSecurityAuditEvents (MITRE ATT&CK T1110.001), correlating IP (ClientIp); Account (ServerPrincipalName).

## Required Telemetry
- **Connectors:** Azure SQL
- **Tables:** `SQLSecurityAuditEvents`
- **Entity mappings:** IP:Address -> `ClientIp`, Account:FullName -> `ServerPrincipalName`

## Detection Query (KQL)
```kql
let TrustedIPs = _GetWatchlist('kv_trusted_ips') | project IPAddress = tostring(IPAddress);
let Failures = SQLSecurityAuditEvents
| where TimeGenerated > ago(2h)
| where Succeeded == false
| where isnotempty(ClientIp) and ClientIp !in (TrustedIPs)
| summarize FailedLogins = count(), Accounts = dcount(ServerPrincipalName), Databases = dcount(DatabaseName) by ClientIp
| where FailedLogins >= 10;
SQLSecurityAuditEvents
| where TimeGenerated > ago(1h)
| where Succeeded == true
| join kind=inner (Failures) on ClientIp
| project TimeGenerated, ClientIp, ServerPrincipalName, LogicalServerName, DatabaseName, ApplicationName, FailedLogins, Accounts
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_ips`
- **Guidance:** Add application and automation egress addresses to kv_trusted_ips and enforce SQL firewall allow-lists.

## Analyst Triage Steps
1. Inspect the triggering SQLSecurityAuditEvents record(s) and pivot on ClientIp, ServerPrincipalName to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting SQLSecurityAuditEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
