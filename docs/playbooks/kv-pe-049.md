# [KV-PE-049] Power Platform Custom Connector Pointing to External Endpoint

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** Persistence
- **Techniques:** T1098
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Power Platform Custom Connector Pointing to External Endpoint. The rule analyzes PowerPlatformAdminActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
1. Review the power platform custom connector pointing to external endpoint alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate power platform custom connector pointing to external endpoint and determine scope.

## Containment Steps
1. Contain the affected entity associated with power platform custom connector pointing to external endpoint using the least disruptive control and preserve evidence.
2. Remediate the root cause for power platform custom connector pointing to external endpoint, rotate exposed credentials, and document the validation outcome.
