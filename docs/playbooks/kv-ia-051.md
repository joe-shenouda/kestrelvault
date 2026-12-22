# [KV-IA-051] External Sender Spoofing Executive Display Name

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1566.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
External Sender Spoofing Executive Display Name. The rule analyzes EmailEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender for Office 365
- **Tables:** `EmailEvents`
- **Entity mappings:** Account:FullName -> `RecipientEmailAddress`

## Detection Query (KQL)
```kql
let VipNames = _GetWatchlist('kv_vip_users') | project DisplayName = tostring(DisplayName);
EmailEvents
| where Timestamp > ago(1h)
| where EmailDirection =~ "Inbound"
| where SenderDisplayName in (VipNames)
| project Timestamp, NetworkMessageId, RecipientEmailAddress, SenderDisplayName, SenderFromAddress, SenderFromDomain, Subject, ThreatTypes
```

## Tuning & Exclusions
- **Watchlists:** `kv_vip_users`
- **Guidance:** Maintain kv_vip_users from the executive roster and suppress exact executive sender addresses through mail flow rules.

## Analyst Triage Steps
1. Review the delivered message or click tied to external sender spoofing executive display name for sender authentication, URL chain, and recipient scope.
2. Confirm whether any recipient interacted with the lure and correlate that activity with sign-in and endpoint telemetry.

## Containment Steps
1. Purge the matching message tenant-wide and block the sender, URL, or file hash in the relevant policy.
2. Revoke sessions and reset credentials for any user who interacted with the external sender spoofing executive display name lure.
