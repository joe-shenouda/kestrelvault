# [KV-DE-029] Defender for Office Safe Links Policy Excluded Domain

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1566.002, T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled DefenseEvasion detection for Defender for Office Safe Links Policy Excluded Domain using OfficeActivity (MITRE ATT&CK T1566.002, T1562.001), correlating Account (UserId); IP (ClientIP).

## Required Telemetry
- **Connectors:** Microsoft 365
- **Tables:** `OfficeActivity`
- **Entity mappings:** Account:FullName -> `UserId`, IP:Address -> `ClientIP`

## Detection Query (KQL)
```kql
OfficeActivity
| where TimeGenerated > ago(1h)
| where Operation has_any ("SafeLinks", "Safe Links", "Set-ATPSafeLinksPolicy", "New-ATPSafeLinksPolicy", "Set-ATPSafeLinksRule", "Set-SafeLinksPolicy", "Set-SafeLinksRule")
| where Parameters has_any ("ExcludedDomains", "ExcludedRecipients", "DoNotRewrite", "Bypass", "false", "Disabled")
| project TimeGenerated, UserId, ClientIP, Operation, Parameters
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Safe Links exclusions require email-security approval and must be limited to documented partner domains.

## Analyst Triage Steps
1. Inspect the triggering OfficeActivity record(s) and pivot on UserId, ClientIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Check for concurrent logging disablement, security tool tampering, process masquerading, or policy modification on the same host or tenant.

## Containment Steps
1. Restore disabled security controls, audit policies, or telemetry pipelines, isolate tampered hosts, and preserve forensic artifacts before remediation.
2. Document root cause, preserve supporting OfficeActivity evidence for incident response, and add vetted exclusions only after owner sign-off.
