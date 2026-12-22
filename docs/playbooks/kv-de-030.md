# [KV-DE-030] Exchange Anti-Phishing Policy Weakened or Bypassed

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1566.002, T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled DefenseEvasion detection for Exchange Anti-Phishing Policy Weakened or Bypassed using OfficeActivity (MITRE ATT&CK T1566.002, T1562.001), correlating Account (UserId); IP (ClientIP).

## Required Telemetry
- **Connectors:** Microsoft 365
- **Tables:** `OfficeActivity`
- **Entity mappings:** Account:FullName -> `UserId`, IP:Address -> `ClientIP`

## Detection Query (KQL)
```kql
OfficeActivity
| where TimeGenerated > ago(1h)
| where Operation has_any ("Set-AntiPhishPolicy", "New-AntiPhishPolicy", "Set-AntiPhishRule", "Set-HostedContentFilterPolicy", "Set-MalwareFilterPolicy")
| where Parameters has_any ("false", "$false", "Disabled", "Bypass", "PhishThresholdLevel", "Off", "\"0\"")
| project TimeGenerated, UserId, ClientIP, Operation, Parameters
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Anti-phishing policy changes require messaging-security approval and must not disable impersonation or mailbox intelligence protections.

## Analyst Triage Steps
1. Inspect the triggering OfficeActivity record(s) and pivot on UserId, ClientIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Check for concurrent logging disablement, security tool tampering, process masquerading, or policy modification on the same host or tenant.

## Containment Steps
1. Restore disabled security controls, audit policies, or telemetry pipelines, isolate tampered hosts, and preserve forensic artifacts before remediation.
2. Document root cause, preserve supporting OfficeActivity evidence for incident response, and add vetted exclusions only after owner sign-off.
