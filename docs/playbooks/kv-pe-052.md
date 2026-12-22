# [KV-PE-052] Tenant SharePoint External Sharing Restrictions Weakened

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1098
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled Persistence detection for Tenant SharePoint External Sharing Restrictions Weakened using OfficeActivity (MITRE ATT&CK T1098), correlating Account (UserId).

## Required Telemetry
- **Connectors:** Microsoft 365
- **Tables:** `OfficeActivity`
- **Entity mappings:** Account:FullName -> `UserId`

## Detection Query (KQL)
```kql
OfficeActivity
| where TimeGenerated > ago(1h)
| where Operation has_any ("Set-SPOTenant", "TenantSharing", "SharingCapability", "Set-SPOTenantSyncClientRestriction")
| where Parameters has_any ("SharingCapability", "ExternalUserSharingOnly", "Anyone", "Anonymous", "ExternalUserAndGuestSharing")
| project TimeGenerated, UserId, Operation, Parameters
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Tenant external sharing changes require security leadership approval and a documented data classification review.

## Analyst Triage Steps
1. Inspect the triggering OfficeActivity record(s) and pivot on UserId to validate whether the activity matches an approved change or expected administrative workflow.
2. Enumerate related scheduled tasks, services, registry keys, inbox/transport rules, OAuth grants, or IAM bindings created within the same window to catch secondary persistence.

## Containment Steps
1. Remove unauthorized persistence artifacts (tasks, services, registry keys, mailbox rules, OAuth apps, or IAM keys) and revoke associated sessions.
2. Document root cause, preserve supporting OfficeActivity evidence for incident response, and add vetted exclusions only after owner sign-off.
