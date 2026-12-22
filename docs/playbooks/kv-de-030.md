# [KV-DE-030] Exchange Anti-Phishing Policy Weakened or Bypassed

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1566.002, T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Exchange Anti-Phishing Policy Weakened or Bypassed. Analyzes OfficeActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
1. Review the delivered message or click tied to exchange anti-phishing policy weakened or bypassed for sender authentication, URL chain, and recipient scope.
2. Confirm whether any recipient interacted with the lure and correlate that activity with sign-in and endpoint telemetry.

## Containment Steps
1. Purge the matching message tenant-wide and block the sender, URL, or file hash in the relevant policy.
2. Revoke sessions and reset credentials for any user who interacted with the exchange anti-phishing policy weakened or bypassed lure.
