# [KV-IA-104] Azure SQL Firewall Brute-Force Followed by Successful Logon

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1110.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Azure SQL Firewall Brute-Force Followed by Successful Logon. The rule analyzes SQLSecurityAuditEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
1. Review the azure sql firewall brute-force followed by successful logon network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for azure sql firewall brute-force followed by successful logon.
