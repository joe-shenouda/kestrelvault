# [KV-DE-029] Defender for Office Safe Links Policy Excluded Domain

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1566.002, T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Defender for Office Safe Links Policy Excluded Domain. Analyzes OfficeActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
1. Review the delivered message or click tied to defender for office safe links policy excluded domain for sender authentication, URL chain, and recipient scope.
2. Confirm whether any recipient interacted with the lure and correlate that activity with sign-in and endpoint telemetry.

## Containment Steps
1. Purge the matching message tenant-wide and block the sender, URL, or file hash in the relevant policy.
2. Revoke sessions and reset credentials for any user who interacted with the defender for office safe links policy excluded domain lure.
