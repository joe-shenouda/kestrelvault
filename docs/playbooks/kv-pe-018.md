# [KV-PE-018] Unplanned Seamless SSO Account Modification Detected

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1484.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled Persistence detection for Unplanned Seamless SSO Account Modification Detected using SecurityEvent (MITRE ATT&CK T1484.002), correlating Account (SubjectUserName); Host (Computer).

## Required Telemetry
- **Connectors:** Windows Security Events via AMA
- **Tables:** `SecurityEvent`
- **Entity mappings:** Account:FullName -> `SubjectUserName`, Host:HostName -> `Computer`

## Detection Query (KQL)
```kql
SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID in (4724, 4742, 4738)
| where TargetUserName has_any ("AZUREADSSOACC", "AZUREADSSOACC$", "SeamlessSSO", "Seamless SSO")
    or AccountName has_any ("AZUREADSSOACC", "AZUREADSSOACC$")
| project TimeGenerated, Computer, EventID, Activity, SubjectUserName, TargetUserName, AccountName, TargetSid, CommandLine
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Entra Connect seamless SSO key rollover must be scheduled with the identity team and confirmed in change control.

## Analyst Triage Steps
1. Inspect the triggering SecurityEvent record(s) and pivot on SubjectUserName, Computer to validate whether the activity matches an approved change or expected administrative workflow.
2. Enumerate related scheduled tasks, services, registry keys, inbox/transport rules, OAuth grants, or IAM bindings created within the same window to catch secondary persistence.

## Containment Steps
1. Remove unauthorized persistence artifacts (tasks, services, registry keys, mailbox rules, OAuth apps, or IAM keys) and revoke associated sessions.
2. Document root cause, preserve supporting SecurityEvent evidence for incident response, and add vetted exclusions only after owner sign-off.
