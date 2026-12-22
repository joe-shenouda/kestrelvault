# [KV-IA-051] External Sender Spoofing Executive Display Name

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1566.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled InitialAccess detection for External Sender Spoofing Executive Display Name using EmailEvents (MITRE ATT&CK T1566.002), correlating Account (RecipientEmailAddress).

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
1. Inspect the triggering EmailEvents record(s) and pivot on RecipientEmailAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting EmailEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
