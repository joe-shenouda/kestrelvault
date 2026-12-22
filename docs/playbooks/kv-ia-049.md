# [KV-IA-049] Email Link Click Leading to Newly Observed External Domain

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1566.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Email Link Click Leading to Newly Observed External Domain. The rule analyzes UrlClickEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender for Office 365
- **Tables:** `UrlClickEvents`
- **Entity mappings:** Account:FullName -> `AccountUpn`, IP:Address -> `IPAddress`, URL:Url -> `Url`

## Detection Query (KQL)
```kql
UrlClickEvents
| where Timestamp > ago(1h)
| where IsClickedThrough == true
| where Url has_any (".top/", ".xyz/", ".click/", ".zip/", ".mov/", ".live/", ".online/", ".ru/", ".cn/", ".cam/")
| project Timestamp, AccountUpn, Url, IPAddress, ActionType, ThreatTypes, Workload
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Maintain approved partner domains with unusual TLDs in kv_trusted_asns or a URL allow-list review.

## Analyst Triage Steps
1. Review the delivered message or click tied to email link click leading to newly observed external domain for sender authentication, URL chain, and recipient scope.
2. Confirm whether any recipient interacted with the lure and correlate that activity with sign-in and endpoint telemetry.

## Containment Steps
1. Purge the matching message tenant-wide and block the sender, URL, or file hash in the relevant policy.
2. Revoke sessions and reset credentials for any user who interacted with the email link click leading to newly observed external domain lure.
