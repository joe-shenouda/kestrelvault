# [KV-IA-103] WAF Exploit Probe Followed by Successful HTTP 200 Response

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1190
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled InitialAccess detection for WAF Exploit Probe Followed by Successful HTTP 200 Response using AGWAccessLogs (MITRE ATT&CK T1190), correlating IP (ClientIp); Host (Host).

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
1. Inspect the triggering AGWAccessLogs record(s) and pivot on ClientIp, Host to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting AGWAccessLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
