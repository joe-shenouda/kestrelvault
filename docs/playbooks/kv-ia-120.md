# [KV-IA-120] Azure Front Door Injection Probe Returning Non-Blocked Payload

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1190
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Azure Front Door Injection Probe Returning Non-Blocked Payload. The rule analyzes AGWAccessLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
1. Compare the azure front door injection probe returning non-blocked payload control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to azure front door injection probe returning non-blocked payload, then verify logging and alerts remain enabled.
