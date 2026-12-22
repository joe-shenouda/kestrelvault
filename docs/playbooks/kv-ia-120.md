# [KV-IA-120] Azure Front Door Injection Probe Returning Non-Blocked Payload

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1190
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled InitialAccess detection for Azure Front Door Injection Probe Returning Non-Blocked Payload using AGWAccessLogs (MITRE ATT&CK T1190), correlating IP (ClientIp); Host (Host).

## Required Telemetry
- **Connectors:** Azure Application Gateway
- **Tables:** `AGWAccessLogs`
- **Entity mappings:** IP:Address -> `ClientIp`, Host:HostName -> `Host`

## Detection Query (KQL)
```kql
AGWAccessLogs
| where TimeGenerated > ago(1h)
| where RequestUri has_any ("union select", "../", "etc/passwd", "xp_cmdshell", "%2e%2e", "/bin/sh", "' or ")
| where HttpStatus !in (400, 403, 404, 406, 429)
| project TimeGenerated, ClientIp, Host, HttpMethod, RequestUri, RequestQuery, HttpStatus, WafMode
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Tune false positives only after confirming the WAF rule remains in prevention mode for the affected path.

## Analyst Triage Steps
1. Inspect the triggering AGWAccessLogs record(s) and pivot on ClientIp, Host to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting AGWAccessLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
