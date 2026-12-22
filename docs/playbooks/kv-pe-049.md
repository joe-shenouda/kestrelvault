# [KV-PE-049] Power Platform Custom Connector Pointing to External Endpoint

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** Persistence
- **Techniques:** T1098
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled Persistence detection for Power Platform Custom Connector Pointing to External Endpoint using PowerPlatformAdminActivity (MITRE ATT&CK T1098), correlating Account (ActorName).

## Required Telemetry
- **Connectors:** Microsoft Power Platform
- **Tables:** `PowerPlatformAdminActivity`
- **Entity mappings:** Account:FullName -> `ActorName`

## Detection Query (KQL)
```kql
PowerPlatformAdminActivity
| where TimeGenerated > ago(1h)
| where EventOriginalType has_any ("CustomConnector", "Connector", "CreateConnector", "UpdateConnector")
| where tostring(PropertyCollection) has_any ("http://", "https://", "endpoint", "external", "host")
| project TimeGenerated, ActorName, EnvironmentId, EventOriginalType, EventResult, Properties
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Custom connectors must point to approved internal APIs; external endpoints require architecture and DLP approval.

## Analyst Triage Steps
1. Inspect the triggering PowerPlatformAdminActivity record(s) and pivot on ActorName to validate whether the activity matches an approved change or expected administrative workflow.
2. Enumerate related scheduled tasks, services, registry keys, inbox/transport rules, OAuth grants, or IAM bindings created within the same window to catch secondary persistence.

## Containment Steps
1. Remove unauthorized persistence artifacts (tasks, services, registry keys, mailbox rules, OAuth apps, or IAM keys) and revoke associated sessions.
2. Document root cause, preserve supporting PowerPlatformAdminActivity evidence for incident response, and add vetted exclusions only after owner sign-off.
