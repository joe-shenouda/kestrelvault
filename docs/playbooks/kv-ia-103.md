# [KV-IA-103] WAF Exploit Probe Followed by Successful HTTP 200 Response

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1190
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
WAF Exploit Probe Followed by Successful HTTP 200 Response. The rule analyzes AGWAccessLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Application Gateway
- **Tables:** `AGWAccessLogs`
- **Entity mappings:** IP:Address -> `ClientIp`, Host:HostName -> `Host`

## Detection Query (KQL)
```kql
AGWAccessLogs
| where TimeGenerated > ago(1h)
| where RequestUri has_any ("union select", "../", "cmd.exe", "powershell", "/bin/sh", "xp_cmdshell", "etc/passwd", "%2e%2e", "jndi:")
| where HttpStatus in (200, 201, 202, 204, 302)
| project TimeGenerated, ClientIp, Host, HttpMethod, RequestUri, RequestQuery, HttpStatus, WafMode
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching waf exploit probe followed by successful http 200 response and record every approved exception in change control.

## Analyst Triage Steps
1. Review the waf exploit probe followed by successful http 200 response network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for waf exploit probe followed by successful http 200 response.
