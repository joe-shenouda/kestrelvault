# [KV-DE-023] Microsoft 365 Unified Audit Logging Disabled

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1562.008
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Scheduled DefenseEvasion detection for Microsoft 365 Unified Audit Logging Disabled using OfficeActivity (MITRE ATT&CK T1562.008), correlating Account (UserId); IP (ClientIP).

## Required Telemetry
- **Connectors:** Microsoft 365
- **Tables:** `OfficeActivity`
- **Entity mappings:** Account:FullName -> `UserId`, IP:Address -> `ClientIP`

## Detection Query (KQL)
```kql
OfficeActivity
| where TimeGenerated > ago(1h)
| where Operation has_any ("Set-AdminAuditLogConfig", "Set-OrganizationConfig")
| where Parameters has "UnifiedAuditLogIngestionEnabled"
| where Parameters has_any ("false", "$false", "Disabled", "disabled", "False")
| project TimeGenerated, UserId, ClientIP, Operation, Parameters
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching microsoft 365 unified audit logging disabled and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering OfficeActivity record(s) and pivot on UserId, ClientIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Check for concurrent logging disablement, security tool tampering, process masquerading, or policy modification on the same host or tenant.

## Containment Steps
1. Restore disabled security controls, audit policies, or telemetry pipelines, isolate tampered hosts, and preserve forensic artifacts before remediation.
2. Document root cause, preserve supporting OfficeActivity evidence for incident response, and add vetted exclusions only after owner sign-off.
